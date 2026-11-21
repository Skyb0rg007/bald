//! Shared x86 GOT instruction classification, reach and rewriting.
#![forbid(unsafe_code)]
use bald_elf_types::{R_X86_64_CODE_4_GOTPCRELX, R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX};
/// Instruction-relaxation decision for GOT-relative relocations.
/// Must be a pure function of the input bytes so the scan pass (deciding GOT
/// slot allocation) and the apply pass agree.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GotUse {
    /// `mov sym@GOTPCREL(%rip), %reg` → `lea sym(%rip), %reg`
    RelaxMovToLea,
    RelaxMov32ToLea,
    RelaxAluToImmediate,
    RelaxAlu32ToImmediate,
    /// `call *sym@GOTPCREL(%rip)` → `addr32 call sym`
    RelaxCallToDirect,
    RelaxJumpToDirect,
    /// Keep a real GOT slot.
    Slot,
}

/// How a relaxable GOT load ends up once addresses are known, as GNU ld and
/// lld choose it: PC-relative while the target is within ±2 GiB, else (no
/// PIC) an absolute `mov $imm32`, else the GOT slot after all. A non-PIC
/// `mov` of an absolute symbol takes the immediate first, as in GNU ld.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GotReach {
    /// `lea sym(%rip), %reg` or `addr32 call sym`.
    PcRelative,
    /// `mov $sym, %reg` (sign-extended 32-bit immediate).
    Immediate,
    /// Out of reach: load the address from the GOT slot.
    Slot,
}

/// Decide [`GotReach`] for a relaxable site of kind `kind` (not
/// [`GotUse::Slot`]) at `place`, its target at `symbol`, the field's addend
/// `addend`. Each distance must stay `margin` inside the 32-bit range: the
/// layout's check passes a margin, so slots it adds absorb the drift of the
/// layout they cause, and the apply pass none.
#[inline]
pub fn gotpcrel_reach(
    kind: GotUse,
    pic: bool,
    absolute: bool,
    (symbol, addend, place): (i64, i64, i64),
    margin: i64,
) -> GotReach {
    let fits = |value: i64| -(1i64 << 31) + margin <= value && value < (1i64 << 31) - margin;
    if kind == GotUse::RelaxAlu32ToImmediate {
        return if !pic && u32::try_from(symbol).is_ok() { GotReach::Immediate } else { GotReach::Slot };
    }
    if kind == GotUse::RelaxAluToImmediate {
        return if !pic && fits(symbol) { GotReach::Immediate } else { GotReach::Slot };
    }
    let pc = fits(symbol.wrapping_add(addend).wrapping_sub(place));
    let imm = !pic
        && match kind {
            GotUse::RelaxMovToLea => fits(symbol),
            GotUse::RelaxMov32ToLea => u32::try_from(symbol).is_ok(),
            GotUse::RelaxAluToImmediate
            | GotUse::RelaxAlu32ToImmediate
            | GotUse::RelaxCallToDirect
            | GotUse::RelaxJumpToDirect
            | GotUse::Slot => false,
        };
    if imm && (absolute || !pc) {
        GotReach::Immediate
    } else if pc {
        GotReach::PcRelative
    } else {
        GotReach::Slot
    }
}

/// Apply dialect policy before classifying assembler-approved relaxations.
#[inline]
pub fn classify_gotpcrel_for(rtype: u32, sec: &[u8], offset: u64, addend: i64, executable: bool, lld: bool) -> GotUse {
    if !lld && rtype == R_X86_64_GOTPCRELX && addend == -4 {
        let off = offset as usize;
        if let Some([opcode, modrm]) = off.checked_sub(2).and_then(|start| sec.get(start..off))
            && sec.len().saturating_sub(off) >= 4
            && alu(*opcode)
            && modrm & 0xc7 == 5
            && off.checked_sub(3).and_then(|at| sec.get(at)).is_none_or(|b| !(0x40..=0x4f).contains(b))
        {
            return GotUse::RelaxAlu32ToImmediate;
        }
    }
    if lld && rtype == R_X86_64_GOTPCREL {
        GotUse::Slot
    } else {
        classify_gotpcrel(rtype, sec, offset, addend, executable)
    }
}

/// Rewrite a relaxable `mov sym@GOTPCREL(%rip), %reg` (legacy REX or APX
/// REX2, whose field is at `off`) to `mov $imm32, %reg`.
pub(crate) fn rewrite_mov_to_immediate(dst: &mut [u8], off: usize, apx: bool) {
    let (prefix, modrm) = (dst[off - 3], dst[off - 1]);
    dst[off - 3] = if apx {
        rex2_reg_to_rm(prefix)
    } else {
        // REX.R moves to REX.B: the register is ModRM.rm in the new form.
        (prefix & 0x48) | ((prefix >> 2) & 1)
    };
    dst[off - 2] = 0xc7;
    dst[off - 1] = 0xc0 | ((modrm >> 3) & 7);
}

pub fn classify_gotpcrel(rtype: u32, sec: &[u8], r_offset: u64, addend: i64, executable: bool) -> GotUse {
    // Relaxation requires the standard -4 addend (value points at the end of
    // the 4-byte field, i.e. the next instruction).
    if addend != -4 {
        return GotUse::Slot;
    }
    let Ok(off) = usize::try_from(r_offset) else {
        return GotUse::Slot;
    };
    let Some(prefix) = sec.get(..off) else {
        return GotUse::Slot;
    };
    if sec.len() - off < 4 {
        return GotUse::Slot;
    }
    // Match suffixes of one checked prefix. This proves every instruction
    // byte is in bounds without repeating bounds checks for individual bytes.
    match (rtype, prefix) {
        (R_X86_64_REX_GOTPCRELX, [.., rex @ 0x40..=0x4f, 0x8b, modrm]) if modrm & 0xc7 == 0x05 => {
            if rex & 8 != 0 {
                GotUse::RelaxMovToLea
            } else {
                GotUse::RelaxMov32ToLea
            }
        }
        // APX REX2 carries W in its payload and needs the complete prefix.
        (R_X86_64_CODE_4_GOTPCRELX, [.., 0xd5, payload, 0x8b, modrm]) if modrm & 0xc7 == 0x05 => {
            if payload & 8 != 0 {
                GotUse::RelaxMovToLea
            } else {
                GotUse::RelaxMov32ToLea
            }
        }
        (R_X86_64_REX_GOTPCRELX, [.., rex @ 0x40..=0x4f, opcode, modrm]) if alu(*opcode) && modrm & 0xc7 == 0x05 => {
            if rex & 8 != 0 {
                GotUse::RelaxAluToImmediate
            } else {
                GotUse::RelaxAlu32ToImmediate
            }
        }
        (R_X86_64_CODE_4_GOTPCRELX, [.., 0xd5, payload, opcode, modrm]) if alu(*opcode) && modrm & 0xc7 == 0x05 => {
            if payload & 8 != 0 {
                GotUse::RelaxAluToImmediate
            } else {
                GotUse::RelaxAlu32ToImmediate
            }
        }
        // A 16-bit `movw` (operand-size prefix) has no 32-bit immediate form.
        (R_X86_64_GOTPCRELX | R_X86_64_GOTPCREL, [.., 0x66, 0x8b, _] | [.., 0x66, 0x40..=0x4f, 0x8b, _]) => {
            GotUse::Slot
        }
        (R_X86_64_GOTPCRELX, [before @ .., 0x8b, modrm])
            if modrm & 0xc7 == 0x05 && before.last().is_none_or(|b| !(0x40..=0x4f).contains(b)) =>
        {
            GotUse::RelaxMov32ToLea
        }
        (R_X86_64_GOTPCRELX, [.., 0xff, 0x15]) => GotUse::RelaxCallToDirect,
        (R_X86_64_GOTPCRELX, [.., 0xff, 0x25]) => GotUse::RelaxJumpToDirect,
        // Legacy GOTPCREL has no assembler relaxation promise. Only accept
        // the same complete instruction forms in executable sections; callers
        // separately prove local binding and a concrete symbol address.
        (R_X86_64_GOTPCREL, [.., 0xff, 0x15]) if executable => GotUse::RelaxCallToDirect,
        (R_X86_64_GOTPCREL, [.., 0x48..=0x4f, 0x8b, modrm]) if executable && modrm & 0xc7 == 0x05 => {
            GotUse::RelaxMovToLea
        }
        (R_X86_64_GOTPCREL, [before @ .., 0x8b, modrm])
            if executable && modrm & 0xc7 == 5 && before.last().is_none_or(|b| !(0x40..=0x4f).contains(b)) =>
        {
            GotUse::RelaxMov32ToLea
        }
        (R_X86_64_GOTPCREL, [.., 0x40..=0x47, 0x8b, modrm]) if executable && modrm & 0xc7 == 5 => {
            GotUse::RelaxMov32ToLea
        }
        _ => GotUse::Slot,
    }
}

/// Move a REX2 payload's ModRM.reg extension bits (R4, R3) to the ModRM.rm
/// ones (B4, B3), keeping W: what `lea m, %reg` → `mov $imm, %reg` needs.
pub fn rex2_reg_to_rm(payload: u8) -> u8 {
    (payload & 0x08) | ((payload >> 2) & 0x10) | ((payload >> 2) & 0x01)
}

fn alu(opcode: u8) -> bool {
    matches!(opcode, 0x03 | 0x0b | 0x13 | 0x1b | 0x23 | 0x2b | 0x33 | 0x3b | 0x85)
}

/// Rewrite only a form already validated by `classify_gotpcrel`.
pub fn rewrite_immediate(dst: &mut [u8], off: usize, kind: GotUse, rtype: u32) {
    let apx = rtype == R_X86_64_CODE_4_GOTPCRELX;
    let rex = rtype != R_X86_64_GOTPCRELX;
    if kind == GotUse::RelaxMovToLea {
        rewrite_mov_to_immediate(dst, off, apx);
        return;
    }
    let reg = (dst[off - 1] >> 3) & 7;
    if kind == GotUse::RelaxMov32ToLea {
        if apx {
            dst[off - 3] = rex2_reg_to_rm(dst[off - 3]);
        } else if rex && let Some(prefix @ 0x40..=0x47) = off.checked_sub(3).map(|at| dst[at]) {
            dst[off - 3] = 0x40 | ((prefix >> 2) & 1);
        }
        dst[off - 2] = 0xc7;
        dst[off - 1] = 0xc0 | reg;
        return;
    }
    let opcode = dst[off - 2];
    if let Some(prefix) = off.checked_sub(3).map(|at| dst[at])
        && (apx || rex && (0x40..=0x4f).contains(&prefix))
    {
        dst[off - 3] = if apx { rex2_reg_to_rm(prefix) } else { (prefix & 0x48) | ((prefix >> 2) & 1) };
    }
    dst[off - 2] = if opcode == 0x85 { 0xf7 } else { 0x81 };
    let group = if opcode == 0x85 { 0 } else { (opcode >> 3) & 7 };
    dst[off - 1] = 0xc0 | (group << 3) | reg;
}
