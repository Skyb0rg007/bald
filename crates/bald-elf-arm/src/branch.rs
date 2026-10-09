//! Which ARM branches need a thunk, decided identically by the thunk planner
//! and the relocation writer.
//!
//! A thunk has two entries, Thumb at +0 and ARM at +4, and jumps to its
//! target in whichever state the target's low bit names. A branch needs one
//! when its target is out of range, or when it cannot change state itself:
//! BL and BLX can be rewritten into each other, B and B.W cannot. A Thumb
//! `b.w` to a PLT entry never needs one, because every entry opens with a
//! Thumb stub.

use crate::{
    R_ARM_CALL, R_ARM_JUMP24, R_ARM_PLT32, R_ARM_THM_CALL, R_ARM_THM_JUMP24, R_ARM_THM_TLS_CALL,
    R_ARM_TLS_CALL,
};

/// Branch reach used to plan thunks: the Thumb range, less mold's margin,
/// for both instruction sets.
pub const THUNK_RANGE: i64 = (1 << 24) - 32;
/// Set in a planned target to demand a thunk whatever the distance: the
/// state change B and B.W cannot make. The thunk jumps to the target
/// without this bit.
pub const FORCED: u64 = 1 << 63;
/// The planned "target" of a kept TLS descriptor call: the trampoline that
/// calls the descriptor's function, synthesized as a thunk.
pub const TLSDESC_TRAMPOLINE: u64 = u64::MAX;

/// Link facts the classification needs.
#[derive(Clone, Copy, Debug, Default)]
pub struct BranchContext {
    /// The `.plt` section's address range.
    pub plt: (u64, u64),
    /// TLS descriptors are kept (a shared library), so TLS calls need the
    /// trampoline.
    pub shared: bool,
    /// BL and BLX may not be rewritten into each other: GNU ld's
    /// `--fix-arm1176` for ARMv5T to ARMv6K code (bar ARMv6T2), so a call
    /// changing state goes through a thunk.
    pub no_blx: bool,
    /// The image may run on a core before ARMv7, where an ALU write to `pc`
    /// does not change state: thunks end with `bx` instead.
    pub pre_v7: bool,
}

impl BranchContext {
    /// What GNU ld allows a link whose merged Tag_CPU_arch is `cpu_arch`
    /// (`check_use_blx`): BLX for ARMv6T2 and ARMv7 on, or for anything
    /// after ARMv4T without the ARM1176 fix.
    pub fn for_arch(cpu_arch: u64, fix_arm1176: bool) -> (bool, bool) {
        const V4T: u64 = 2;
        const V6T2: u64 = 8;
        const V6K: u64 = 9;
        const V7: u64 = 10;
        let blx = if fix_arm1176 {
            cpu_arch == V6T2 || cpu_arch > V6K
        } else {
            cpu_arch > V4T
        };
        (!blx, cpu_arch < V7)
    }

    /// Bytes per thunk: a pre-ARMv7 thunk ends with `bx ip`.
    pub fn thunk_size(self) -> u64 {
        if self.pre_v7 { 20 } else { 16 }
    }
}

/// Whether a relocation is a Thumb instruction's.
pub fn is_thumb_reloc(rtype: u32) -> bool {
    matches!(
        rtype,
        R_ARM_THM_CALL | R_ARM_THM_JUMP24 | R_ARM_THM_TLS_CALL
    )
}

/// The state a branch lands in. A section symbol or local label names a
/// place, not a function, and carries no Thumb bit, so the caller's state
/// is the only guess that cannot be wrong.
#[inline]
pub fn target_is_thumb(caller_thumb: bool, value: u64, place_symbol: bool) -> bool {
    if place_symbol {
        caller_thumb
    } else {
        value & 1 != 0
    }
}

/// The planned target of a branch relocation, or `None` for a relocation
/// that is no branch or a weak call to nothing (which becomes a NOP). The
/// destination is the symbol plus the addend with the pipeline bias the
/// assembler folded into it removed, so it names the function itself.
pub fn thunk_target(
    ctx: BranchContext,
    rtype: u32,
    value: u64,
    addend: i64,
    place_symbol: bool,
) -> Option<u64> {
    let thumb = is_thumb_reloc(rtype);
    match rtype {
        R_ARM_TLS_CALL | R_ARM_THM_TLS_CALL => return ctx.shared.then_some(TLSDESC_TRAMPOLINE),
        R_ARM_CALL | R_ARM_JUMP24 | R_ARM_PLT32 | R_ARM_THM_CALL | R_ARM_THM_JUMP24 => {}
        _ => return None,
    }
    if value == 0 {
        return None;
    }
    let bias = if thumb { 4 } else { 8 };
    let dest = value.wrapping_add_signed(addend).wrapping_add(bias);
    let to_thumb = target_is_thumb(thumb, value, place_symbol);
    let in_plt = dest >= ctx.plt.0 && dest < ctx.plt.1;
    let forced = match rtype {
        R_ARM_JUMP24 | R_ARM_PLT32 => to_thumb,
        R_ARM_THM_JUMP24 => !to_thumb && !in_plt,
        R_ARM_CALL => to_thumb && ctx.no_blx,
        R_ARM_THM_CALL => !to_thumb && !in_plt && ctx.no_blx,
        _ => false,
    };
    // A place symbol's destination carries the caller's state explicitly.
    let dest = if place_symbol {
        (dest & !1) | u64::from(to_thumb)
    } else {
        dest
    };
    Some(if forced { dest | FORCED } else { dest })
}

/// Bytes of the thunk `thunk_code` writes for `target`.
pub fn thunk_len(target: u64, pre_v7: bool) -> u64 {
    if pre_v7 && target != TLSDESC_TRAMPOLINE {
        20
    } else {
        16
    }
}

/// The instructions of a thunk entry at `at` jumping to `target` (bit 0
/// set for a Thumb target), or of the TLS descriptor trampoline. The code is
/// little-endian in a big-endian (BE8) image too; its literal is data.
/// `pre_v7`: the ARMv4T-safe form, `ctx.thunk_size()` bytes long.
pub fn thunk_code(at: u64, target: u64, big_endian: bool, pre_v7: bool) -> Vec<u8> {
    if pre_v7 && target != TLSDESC_TRAMPOLINE {
        // .thumb: bx pc; nop — .arm: ldr ip, 1f; add ip, ip, pc; bx ip;
        // 1: .word — `bx` changes state on every core that has Thumb.
        let target = target & !FORCED;
        let mut code = vec![0x78, 0x47, 0xc0, 0x46];
        for word in [0xe59f_c004u32, 0xe08c_c00f, 0xe12f_ff1c] {
            code.extend_from_slice(&word.to_le_bytes());
        }
        let delta = target.wrapping_sub(at + 16) as u32;
        code.extend_from_slice(&if big_endian {
            delta.to_be_bytes()
        } else {
            delta.to_le_bytes()
        });
        return code;
    }
    let mut code = vec![0u8; 16];
    if target == TLSDESC_TRAMPOLINE {
        for (i, word) in [0xe08e_0000u32, 0xe590_1004, 0xe12f_ff11, 0xe320_f000]
            .iter()
            .enumerate()
        {
            // add r0, lr, r0; ldr r1, [r0, #4]; bx r1; nop
            code[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        return code;
    }
    let target = target & !FORCED;
    // .thumb: bx pc; nop — .arm: ldr ip, 1f; add pc, ip, pc; 1: .word
    // In ARM state an ALU write to pc interworks, so the low bit of the
    // loaded offset picks the target's state.
    code[..4].copy_from_slice(&[0x78, 0x47, 0xc0, 0x46]);
    code[4..8].copy_from_slice(&0xe59f_c000u32.to_le_bytes());
    code[8..12].copy_from_slice(&0xe08c_f00fu32.to_le_bytes());
    let delta = target.wrapping_sub(at + 16) as u32;
    let delta = if big_endian {
        delta.to_be_bytes()
    } else {
        delta.to_le_bytes()
    };
    code[12..16].copy_from_slice(&delta);
    code
}
