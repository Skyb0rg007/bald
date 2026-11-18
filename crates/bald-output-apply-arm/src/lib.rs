//! 32-bit ARM relocation application, after mold's `arch-arm32.cc`.
//!
//! The addend arrived in RELA form — widening decoded it from the field —
//! and each arm writes the result back into the same field, keeping every
//! bit of the instruction outside it. Branches are where ARM differs from
//! every other bald target: the low bit of a code address says which
//! instruction set lives there, so a call may have to become BLX (or back
//! to BL), and a B or B.W that cannot change state goes through a thunk.
//!
//! `BE`: an armeb (BE32) object, whose instructions and data are both
//! big-endian here; a BE8 link turns the code around afterwards.

use anyhow::Result;

use bald_elf_arm::encode::write as encode;
use bald_elf_arm::{
    Field, R_ARM_BASE_PREL, R_ARM_CALL, R_ARM_GOT_BREL, R_ARM_GOT_PREL, R_ARM_GOTOFF32, R_ARM_JUMP24, R_ARM_MOVT_ABS,
    R_ARM_MOVT_PREL, R_ARM_MOVW_ABS_NC, R_ARM_MOVW_PREL_NC, R_ARM_NONE, R_ARM_PLT32, R_ARM_PREL31, R_ARM_REL32,
    R_ARM_TARGET1, R_ARM_TARGET2, R_ARM_THM_CALL, R_ARM_THM_JUMP8, R_ARM_THM_JUMP11, R_ARM_THM_JUMP19,
    R_ARM_THM_JUMP24, R_ARM_THM_MOVT_ABS, R_ARM_THM_MOVT_PREL, R_ARM_THM_MOVW_ABS_NC, R_ARM_THM_MOVW_PREL_NC,
    R_ARM_THM_TLS_CALL, R_ARM_TLS_CALL, R_ARM_TLS_GD32, R_ARM_TLS_GOTDESC, R_ARM_TLS_IE32, R_ARM_TLS_LDM32,
    R_ARM_TLS_LDO32, R_ARM_TLS_LE32, R_ARM_V4BX, load, store,
};
use bald_elf_arm::{R_ARM_ABS8, R_ARM_ABS16, R_ARM_THM_ALU_ABS_G0_NC, R_ARM_THM_ALU_ABS_G3_NC};
use bald_elf_arm::{
    R_ARM_ALU_PC_G0_NC, R_ARM_ALU_PC_G2, R_ARM_LDR_PC_G0, R_ARM_LDR_PC_G1, R_ARM_LDR_PC_G2, R_ARM_LDRS_PC_G0,
    R_ARM_LDRS_PC_G2, R_ARM_PC24, R_ARM_THM_ALU_PREL_11_0, R_ARM_THM_PC8, R_ARM_THM_PC12,
};
use bald_elf_arm_pc::{PcField, group_residual};
use bald_elf_types::R_ARM_ABS32;

const ARM_NOP: u32 = 0xe320_f000;
/// `nop.w`, as the word its two halfwords make.
const THUMB_NOP_W: u32 = 0x8000_f3af;
/// `nop` (Thumb, 16-bit).
const THUMB_NOP: u32 = 0xbf00;

/// LLD's place-relative value for an unbound undefined weak ARM symbol.
pub fn undefined_relative_weak(rtype: u32, place: i64) -> Option<i64> {
    match rtype {
        R_ARM_THM_PC8 | R_ARM_THM_PC12 | R_ARM_THM_ALU_PREL_11_0 => Some(place & !3),
        R_ARM_REL32 | R_ARM_MOVW_PREL_NC | R_ARM_MOVT_PREL | R_ARM_THM_MOVW_PREL_NC | R_ARM_THM_MOVT_PREL => {
            Some(place)
        }
        _ => None,
    }
}

/// What a TLS descriptor sequence becomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsDesc {
    /// Kept (a shared library): the descriptor slot's address.
    Keep(u64),
    /// Initial-exec: the TP-offset slot's address.
    Initial(u64),
    /// Local-exec: the offset is a link-time constant.
    Local,
}

/// Values used to apply one ARM relocation. `symbol`, `addend` and `place`
/// are S, A and P; a code symbol's S carries its Thumb bit.
#[derive(Clone, Copy)]
pub struct ApplyInput {
    pub static_base: i64,
    pub offset: usize,
    pub rtype: u32,
    pub symbol: i64,
    pub addend: i64,
    pub place: i64,
    pub thread_pointer: i64,
    /// Start of the TLS block: what a DTP-relative offset is measured from.
    pub tls_block: i64,
    /// The GOT base `_GLOBAL_OFFSET_TABLE_` names.
    pub got: i64,
    /// The GOT slot a GOT-relative form names.
    pub got_slot: Option<u64>,
    pub tls_desc: TlsDesc,
    /// A weak reference nothing defines: calls to it become NOPs.
    pub undef_weak: bool,
    /// The branch target is Thumb code.
    pub thumb_target: bool,
    /// The target is a PLT entry, whose Thumb stub is 4 bytes before it.
    pub plt_entry: bool,
    /// The thunk (or TLS trampoline) planned for this site, if any.
    pub thunk: Option<u64>,
    /// An absolute word the loader binds with a symbolic REL relocation:
    /// it adds the symbol to what is here, so only the addend belongs here.
    pub symbolic: bool,
    /// `--fix-v4bx`: an R_ARM_V4BX `bx rn` becomes `mov pc, rn`.
    pub fix_v4bx: bool,
    /// `--fix-v4bx-interworking`: the glue takes every R_ARM_V4BX but
    /// `bx pc`, which becomes `mov pc, pc` as under `--fix-v4bx`.
    pub v4bx_interworking: bool,
    pub cpu_arch: u64,
    pub no_blx: bool,
    pub lld: bool,
}

impl ApplyInput {
    /// SB fields consume the symbol state and segment origin, without GOT,
    /// branch or TLS routing. Other application context is irrelevant.
    #[inline]
    pub fn for_static_base(
        offset: usize,
        rtype: u32,
        static_base: i64,
        symbol: i64,
        addend: i64,
        thumb_target: bool,
    ) -> Self {
        debug_assert!(bald_elf_arm::static_base_relative(rtype));
        Self {
            offset,
            rtype,
            static_base,
            symbol,
            addend,
            thumb_target,
            place: 0,
            thread_pointer: 0,
            tls_block: 0,
            got: 0,
            got_slot: None,
            tls_desc: TlsDesc::Local,
            undef_weak: false,
            plt_entry: false,
            thunk: None,
            symbolic: false,
            fix_v4bx: false,
            v4bx_interworking: false,
            cpu_arch: 0,
            no_blx: false,
            lld: false,
        }
    }
}

/// The field a whole rewritten instruction occupies.
const fn insn_field(thumb: bool) -> Field {
    if thumb { Field::ThumbBranch25 } else { Field::Word }
}

/// Whether a call to a place (a section or local label, which carries no
/// Thumb bit) at `offset` lands in Thumb code: BLX changes the caller's
/// state and BL keeps it, as written, which GNU ld and lld preserve.
/// `None` for anything but R_ARM_CALL and R_ARM_THM_CALL.
pub fn place_call_thumb<const BE: bool>(dst: &[u8], offset: usize, rtype: u32) -> Option<bool> {
    bald_elf_arm::branch::encoded_call_thumb::<BE>(dst, offset, rtype)
}

#[inline]
fn fits(v: i64, bits: u32) -> bool {
    let lim = 1i64 << (bits - 1);
    (-lim..lim).contains(&v)
}

/// Apply one ARM relocation.
pub fn apply<const BE: bool>(dst: &mut [u8], mut input: ApplyInput, err: &dyn Fn(&str) -> anyhow::Error) -> Result<()> {
    if bald_elf_arm::static_base_relative(input.rtype) {
        let kind = input.rtype;
        input.symbol -= input.static_base;
        if matches!(kind, 86 | 89) && !(0..65536).contains(&(input.symbol + input.addend)) {
            return Err(err("is out of range"));
        }
        if (81..=83).contains(&kind) {
            let bytes = dst.get_mut(input.offset..input.offset + 4).ok_or_else(|| err("has out-of-bounds offset"))?;
            let word = load::<BE>(bytes, Field::Word);
            let value = (input.symbol + input.addend) as i32;
            let rem = group_residual(kind - 81, value.unsigned_abs());
            if rem > 1020 || rem & 3 != 0 {
                return Err(err("is out of range"));
            }
            store::<BE>(bytes, Field::Word, (word & !0x0080_00ff) | if value >= 0 { 1 << 23 } else { 0 } | (rem >> 2));
            return Ok(());
        }
        if (70..=80).contains(&kind) {
            input.place = 0;
        }
        if matches!(kind, 9 | 84..=89) && input.thumb_target {
            input.symbol |= 1;
        }
        input.rtype = bald_elf_arm::sb_field_type(kind);
    }
    let ApplyInput { offset: off, rtype, symbol: s, addend: a, place: p, .. } = input;
    // `--fix-v4bx`, as GNU ld rewrites it: keep the condition and Rm, make
    // the rest MOV PC, Rm, which an ARMv4 core without BX runs.
    if rtype == R_ARM_V4BX && (input.fix_v4bx || input.v4bx_interworking) {
        let insn = dst.get(off..off + 4).ok_or_else(|| err("has out-of-bounds offset"))?;
        let word = load::<BE>(insn, Field::Word);
        if input.fix_v4bx || word & 0x0fff_ffff == 0x012f_ff1f {
            if word & 0x0fff_fff0 != 0x012f_ff10 {
                return Err(err("does not mark a BX instruction"));
            }
            store::<BE>(&mut dst[off..], Field::Word, (word & 0xf000_000f) | 0x01a0_f000);
        }
        return Ok(());
    }
    let Some(field) = bald_elf_arm::field(rtype) else {
        return Err(bald_error::unsupported(err("is not supported for 32-bit ARM").to_string()));
    };
    let width = field.width();
    if off.checked_add(width).is_none_or(|end| end > dst.len()) {
        return Err(err("has out-of-bounds offset"));
    }
    let word = load::<BE>(&dst[off..], field);
    let put = |dst: &mut [u8], v: i64| store::<BE>(&mut dst[off..], field, encode(field, word, v as u32));
    let slot = || input.got_slot.map(|slot| slot as i64).ok_or_else(|| err("has no GOT slot"));
    let thunk = |entry: i64| {
        input
            .thunk
            .map(|thunk| thunk as i64 + entry)
            .ok_or_else(|| err("is out of range or changes instruction set, and has no thunk"))
    };
    // In these address relocations a Thumb symbol already carries bit zero.
    // Adding an even offset to the tagged value gives (S + A) | T, since
    // A's low bit cannot affect that expression when T is set.
    let t = i64::from(input.thumb_target);
    let address = || (s & !t).wrapping_add(a);
    let pointer = || s.wrapping_add(a & !t);
    match rtype {
        R_ARM_NONE | R_ARM_V4BX => {}
        R_ARM_ABS32 | R_ARM_TARGET1 => put(dst, if input.symbolic { a } else { pointer() }),
        R_ARM_REL32 => put(dst, pointer() - p),
        R_ARM_PREL31 => {
            let v = i64::from((pointer() - p) as i32);
            if !fits(v, 31) {
                return Err(err("is out of range"));
            }
            put(dst, v);
        }
        R_ARM_BASE_PREL => put(dst, input.got + a - p),
        R_ARM_GOTOFF32 => put(dst, pointer() - input.got),
        R_ARM_GOT_PREL | R_ARM_TARGET2 => put(dst, slot()? + a - p),
        R_ARM_GOT_BREL => put(dst, slot()? - input.got + a),
        R_ARM_MOVW_ABS_NC | R_ARM_THM_MOVW_ABS_NC => put(dst, pointer()),
        R_ARM_MOVT_ABS | R_ARM_THM_MOVT_ABS => put(dst, address() >> 16),
        R_ARM_MOVW_PREL_NC | R_ARM_THM_MOVW_PREL_NC => put(dst, pointer() - p),
        R_ARM_MOVT_PREL | R_ARM_THM_MOVT_PREL => put(dst, (address() - p) >> 16),
        // Thumb-1 execute-only code builds an address a byte at a time.
        R_ARM_THM_ALU_ABS_G0_NC..=R_ARM_THM_ALU_ABS_G3_NC => {
            put(dst, pointer() >> (8 * (rtype - R_ARM_THM_ALU_ABS_G0_NC)));
        }
        // Signed or unsigned, as GNU ld checks them.
        R_ARM_ABS16 | R_ARM_ABS8 => {
            let bits = if rtype == R_ARM_ABS16 { 16 } else { 8 };
            // ELF32 symbol values arrive zero-extended. Interpret the
            // address modulo 2^32 before checking a narrow signed/unsigned
            // field, just as for i386 and m68k.
            let v = i64::from((s + a) as i32);
            if !(-(1 << (bits - 1))..1 << bits).contains(&v) {
                return Err(err("is out of range"));
            }
            put(dst, v);
        }
        // ARM ADR, LDR and LDRD of a PC-relative address, as lld relocates
        // them: group n holds what groups 0..n left, and only that.
        R_ARM_LDR_PC_G0 | R_ARM_ALU_PC_G0_NC..=R_ARM_LDRS_PC_G2 => {
            let v = (s + a - p) as i32;
            let alu = (R_ARM_ALU_PC_G0_NC..=R_ARM_ALU_PC_G2).contains(&rtype);
            // A literal load of a Thumb function means its first byte.
            let v = if !alu && input.thumb_target { v & !1 } else { v };
            let group = match rtype {
                R_ARM_LDR_PC_G0 => 0,
                R_ARM_ALU_PC_G0_NC..=R_ARM_ALU_PC_G2 => (rtype - R_ARM_ALU_PC_G0_NC) / 2,
                R_ARM_LDR_PC_G1 | R_ARM_LDR_PC_G2 => rtype - R_ARM_LDR_PC_G1 + 1,
                _ => rtype - R_ARM_LDRS_PC_G0,
            };
            let rem = group_residual(group, v.unsigned_abs());
            let Field::Pc(pc) = field else {
                return Err(err("has no PC-relative field"));
            };
            let new = pc.encode(word, v < 0, rem);
            // G0_NC and G1_NC (57, 59) keep what fits a rotated immediate.
            let fits = match pc {
                PcField::ArmLdr => rem <= 0xfff,
                PcField::ArmLdrs => rem <= 0xff,
                PcField::ArmAlu | PcField::ThumbPc8 | PcField::ThumbAdr | PcField::ThumbLdr => {
                    matches!(rtype, 57 | 59) || pc.read(new).unsigned_abs() == u64::from(rem)
                }
            };
            if !fits {
                return Err(err("is out of range"));
            }
            store::<BE>(&mut dst[off..], field, new);
        }
        // Thumb ADR and LDR (literal): S + A - Align(P, 4).
        R_ARM_THM_PC8 | R_ARM_THM_PC12 | R_ARM_THM_ALU_PREL_11_0 => {
            let v = i64::from((s + a - (p & !3)) as i32);
            let adr = rtype == R_ARM_THM_ALU_PREL_11_0;
            let v = if !adr && input.thumb_target { v & !1 } else { v };
            if (rtype == R_ARM_THM_PC8 && !(0..0x400).contains(&v)) || v.abs() > 0xfff {
                return Err(err("is out of range"));
            }
            if rtype == R_ARM_THM_PC8 && v & 3 != 0 {
                return Err(err("is not a multiple of 4"));
            }
            put(dst, v);
        }
        R_ARM_TLS_GD32 | R_ARM_TLS_LDM32 | R_ARM_TLS_IE32 => put(dst, slot()? + a - p),
        R_ARM_TLS_LDO32 => put(dst, s + a - input.tls_block),
        R_ARM_TLS_LE32 => put(dst, s + a - input.thread_pointer),
        // The literal word of `ldr r0, 1f; 2: bl sym(tlscall); ...; 1: .word
        // sym(tlsdesc) + (. - 2b)`. A is odd when the call is Thumb.
        R_ARM_TLS_GOTDESC => {
            let odd = a & 1 != 0;
            let v = match input.tls_desc {
                TlsDesc::Keep(desc) => desc as i64 - p + a - if odd { 6 } else { 4 },
                TlsDesc::Initial(slot) => slot as i64 - p + a - if odd { 5 } else { 8 },
                TlsDesc::Local => s - input.thread_pointer,
            };
            put(dst, v);
        }
        R_ARM_TLS_CALL => {
            let insn = match input.tls_desc {
                TlsDesc::Keep(_) => encode(Field::ArmBranch, 0xeb00_0000, (thunk(0)? - p - 8) as u32),
                // ldr r0, [pc, r0]
                TlsDesc::Initial(_) => 0xe79f_0000,
                // GNU ld writes `mov r0, r0`, which every core runs.
                TlsDesc::Local if !input.lld => 0xe1a0_0000,
                TlsDesc::Local => ARM_NOP,
            };
            store::<BE>(&mut dst[off..], Field::Word, insn);
        }
        R_ARM_THM_TLS_CALL => {
            let insn = match input.tls_desc {
                // blx to the ARM trampoline.
                TlsDesc::Keep(_) => {
                    let v = (thunk(0)? - p - 4 + 3) & !3;
                    encode(Field::ThumbBranch25, word, v as u32) & !0x1000_0000
                }
                // add r0, pc; ldr r0, [r0] — `ldr r0, [pc, r0]` has no
                // Thumb encoding.
                TlsDesc::Initial(_) => 0x6800_4478,
                // Two 16-bit NOPs where Thumb-2 may be missing, as GNU ld.
                TlsDesc::Local if !bald_elf_arm::branch::has_thumb2(input.cpu_arch) => THUMB_NOP << 16 | THUMB_NOP,
                TlsDesc::Local => THUMB_NOP_W,
            };
            store::<BE>(&mut dst[off..], Field::ThumbBranch25, insn);
        }
        // A branch to an undefined weak symbol nothing bound falls through,
        // as calls and B.W do (lld branches to the next instruction).
        R_ARM_THM_JUMP8 | R_ARM_THM_JUMP11 | R_ARM_THM_JUMP19 if input.undef_weak => {
            let nop = if width == 2 {
                if bald_elf_arm::branch::has_j1j2(input.cpu_arch) { THUMB_NOP } else { 0x46c0 }
            } else {
                if input.lld {
                    encode(field, load::<BE>(&dst[off..], field), 0)
                } else {
                    weak_thumb(input.cpu_arch, false)
                }
            };
            store::<BE>(&mut dst[off..], field, nop);
        }
        R_ARM_THM_JUMP19 => {
            let s = if input.plt_entry { s - 4 } else { s };
            let direct = s + a - p;
            let value = if (input.thumb_target || input.plt_entry) && fits(direct, 21) {
                direct
            } else {
                thunk(0)? - p - THUMB_BIAS
            };
            if !fits(value, 21) {
                return Err(err("conditional branch thunk is out of range"));
            }
            put(dst, value);
        }
        R_ARM_THM_JUMP8 | R_ARM_THM_JUMP11 => {
            let bits = match rtype {
                R_ARM_THM_JUMP8 => 9,
                R_ARM_THM_JUMP11 => 12,
                _ => 21,
            };
            // A PLT entry is entered through its Thumb stub.
            let s = if input.plt_entry { s - 4 } else { s };
            let v = s + a - p;
            if !fits(v, bits) {
                return Err(err("is out of range"));
            }
            if !input.thumb_target && !input.plt_entry {
                return Err(err("branches to ARM code, which a Thumb B cannot reach"));
            }
            put(dst, v);
        }
        R_ARM_CALL | R_ARM_JUMP24 | R_ARM_PC24 | R_ARM_PLT32 | R_ARM_THM_CALL | R_ARM_THM_JUMP24 => {
            apply_branch::<BE>(dst, input, word, &thunk)?;
        }
        _ => {
            return Err(bald_error::unsupported(err("is not supported for 32-bit ARM").to_string()));
        }
    }
    Ok(())
}

/// How far ahead of a Thumb and an ARM branch its PC reads.
const THUMB_BIAS: i64 = 4;
const ARM_BIAS: i64 = 8;

/// Calls and jumps: direct when the instruction can reach the target in its
/// state, BL/BLX rewritten as needed, and through the planned thunk when
/// not. A weak call to nothing falls through to the next instruction.
///
/// The thunk already jumps to the symbol plus the addend
/// (`bald_elf_arm::branch::thunk_target`), so a branch enters it with only
/// the pipeline bias: the addend of `bl f+8` must not move it 8 bytes into
/// the thunk.
fn apply_branch<const BE: bool>(
    dst: &mut [u8],
    input: ApplyInput,
    word: u32,
    thunk: &dyn Fn(i64) -> Result<i64>,
) -> Result<()> {
    let ApplyInput { offset: off, rtype, symbol: s, addend: a, place: p, thumb_target, .. } = input;
    let thumb = matches!(rtype, R_ARM_THM_CALL | R_ARM_THM_JUMP24);
    if input.undef_weak {
        let nop = if thumb {
            if input.lld && rtype == R_ARM_THM_JUMP24 {
                encode(Field::ThumbBranch25, load::<BE>(&dst[off..], Field::ThumbBranch25), 0)
            } else {
                weak_thumb(input.cpu_arch, input.lld)
            }
        } else if input.cpu_arch >= 7 {
            ARM_NOP
        } else {
            0xe1a0_0000
        };
        store::<BE>(&mut dst[off..], insn_field(thumb), nop);
        return Ok(());
    }
    let insn = match rtype {
        R_ARM_THM_CALL => {
            let stub = input.plt_entry && input.no_blx;
            let s = if stub { s - 4 } else { s };
            let thumb_target = thumb_target || stub;
            let bits = if bald_elf_arm::branch::has_j1j2(input.cpu_arch) { 25 } else { 23 };
            let v = s + a - p;
            // BLX targets Align(PC, 4): round the displacement up to it, from
            // the ARM target's address (an odd absolute one has the Thumb bit).
            let aligned = ((s & !1) + a - p + 3) & !3;
            if thumb_target && fits(v, bits) {
                encode(Field::ThumbBranch25, word, v as u32) | 0x1000_0000
            } else if !thumb_target && !input.no_blx && fits(aligned, bits) && input.thunk.is_none() {
                // BLX, unless the plan sent this call through a thunk
                // (`--fix-arm1176` forbids the rewrite).
                encode(Field::ThumbBranch25, word, aligned as u32) & !0x1000_0000
            } else {
                let v = thunk(0)? - p - THUMB_BIAS;
                encode(Field::ThumbBranch25, word, v as u32) | 0x1000_0000
            }
        }
        R_ARM_THM_JUMP24 => {
            // A PLT entry is entered through its Thumb stub.
            let s = if input.plt_entry { s - 4 } else { s };
            let v = s + a - p;
            let bits = if bald_elf_arm::branch::has_j1j2(input.cpu_arch) { 25 } else { 23 };
            if (thumb_target || input.plt_entry) && fits(v, bits) {
                encode(Field::ThumbBranch25, word, v as u32)
            } else {
                encode(Field::ThumbBranch25, word, (thunk(0)? - p - THUMB_BIAS) as u32)
            }
        }
        R_ARM_CALL => {
            let v = s + a - p;
            // BLX, unless the plan sent this call through a thunk
            // (`--fix-arm1176` forbids the rewrite).
            if fits(v, 26) && thumb_target && input.thunk.is_none() {
                // BLX: the halfword bit of the displacement goes in H.
                0xfa00_0000 | ((((v >> 1) & 1) as u32) << 24) | (((v >> 2) as u32) & 0x00ff_ffff)
            } else if fits(v, 26) && !thumb_target {
                encode(Field::ArmBranch, 0xeb00_0000, v as u32)
            } else {
                encode(Field::ArmBranch, 0xeb00_0000, (thunk(4)? - p - ARM_BIAS) as u32)
            }
        }
        // R_ARM_JUMP24, R_ARM_PLT32: B<cond> keeps its condition.
        _ => {
            let v = s + a - p;
            if !thumb_target && fits(v, 26) {
                encode(Field::ArmBranch, word, v as u32)
            } else {
                encode(Field::ArmBranch, word, (thunk(4)? - p - ARM_BIAS) as u32)
            }
        }
    };
    store::<BE>(&mut dst[off..], insn_field(thumb), insn);
    Ok(())
}

fn weak_thumb(cpu_arch: u64, lld: bool) -> u32 {
    if bald_elf_arm::branch::has_thumb2(cpu_arch) {
        THUMB_NOP_W
    } else if lld {
        0xf800_f000
    } else {
        0x46c0_e000
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `blx` to a place switches state and `bl` keeps it, in either order of
    /// bytes; other relocations have no call to read.
    #[test]
    fn place_calls_keep_the_state_their_instruction_names() {
        // Thumb `bl` (f000 f800) and `blx` (f000 e800); ARM `bl` and `blx`.
        let thumb_bl = [0x00, 0xf0, 0x00, 0xf8];
        let thumb_blx = [0x00, 0xf0, 0x00, 0xe8];
        assert_eq!(place_call_thumb::<false>(&thumb_bl, 0, R_ARM_THM_CALL), Some(true));
        assert_eq!(place_call_thumb::<false>(&thumb_blx, 0, R_ARM_THM_CALL), Some(false));
        let swap = |b: [u8; 4]| [b[1], b[0], b[3], b[2]];
        assert_eq!(place_call_thumb::<true>(&swap(thumb_blx), 0, R_ARM_THM_CALL), Some(false));
        assert_eq!(place_call_thumb::<false>(&0xeb00_0000u32.to_le_bytes(), 0, R_ARM_CALL), Some(false));
        assert_eq!(place_call_thumb::<false>(&0xfa00_0000u32.to_le_bytes(), 0, R_ARM_CALL), Some(true));
        assert_eq!(place_call_thumb::<true>(&0xfb00_0000u32.to_be_bytes(), 0, R_ARM_CALL), Some(true));
        assert_eq!(place_call_thumb::<false>(&thumb_bl, 1, R_ARM_THM_CALL), None);
        assert_eq!(place_call_thumb::<false>(&thumb_bl, 0, R_ARM_JUMP24), None);
    }
}
