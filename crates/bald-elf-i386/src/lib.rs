//! i386 relocation names for diagnostics and REL addend widths, kept out
//! of `bald-elf-types`, whose size the targets share.

use bald_elf_types::{
    R_386_8, R_386_16, R_386_32, R_386_32PLT, R_386_COPY, R_386_GLOB_DAT, R_386_GOT32, R_386_GOT32X, R_386_GOTOFF,
    R_386_GOTPC, R_386_IRELATIVE, R_386_JMP_SLOT, R_386_NONE, R_386_PC8, R_386_PC16, R_386_PC32, R_386_PLT32,
    R_386_RELATIVE, R_386_SIZE32, R_386_TLS_DESC, R_386_TLS_DESC_CALL, R_386_TLS_DTPMOD32, R_386_TLS_DTPOFF32,
    R_386_TLS_GD, R_386_TLS_GD_32, R_386_TLS_GD_POP, R_386_TLS_GD_PUSH, R_386_TLS_GOTDESC, R_386_TLS_GOTIE,
    R_386_TLS_IE, R_386_TLS_IE_32, R_386_TLS_LDM, R_386_TLS_LDM_32, R_386_TLS_LDM_POP, R_386_TLS_LDM_PUSH,
    R_386_TLS_LDO_32, R_386_TLS_LE, R_386_TLS_LE_32, R_386_TLS_TPOFF, R_386_TLS_TPOFF32,
};

/// An i386 relocation's name. The numbers overlap x86-64's — `R_386_32` is
/// 1, which is `R_X86_64_64` — so a diagnostic that used the wrong table
/// named a relocation the object does not contain.
pub fn rtype_name(rtype: u32) -> String {
    #[rustfmt::skip]
    const NAMES: bald_indexed_names::IndexedNames<36> =
        bald_indexed_names::IndexedNames::new(concat!(
            "R_386_NONE\0", "R_386_32\0", "R_386_PC32\0",
            "R_386_GOT32\0", "R_386_PLT32\0", "R_386_COPY\0",
            "R_386_GLOB_DAT\0", "R_386_JMP_SLOT\0", "R_386_RELATIVE\0",
            "R_386_GOTOFF\0", "R_386_GOTPC\0", "R_386_32PLT\0",
            "R_386_TLS_TPOFF\0", "R_386_TLS_IE\0", "R_386_TLS_GOTIE\0",
            "R_386_TLS_LE\0", "R_386_TLS_GD\0", "R_386_TLS_LDM\0",
            "R_386_16\0", "R_386_PC16\0", "R_386_8\0",
            "R_386_PC8\0", "R_386_TLS_GD_32\0", "R_386_TLS_LDM_32\0",
            "R_386_TLS_LDO_32\0", "R_386_TLS_IE_32\0", "R_386_TLS_LE_32\0",
            "R_386_TLS_DTPMOD32\0", "R_386_TLS_DTPOFF32\0", "R_386_TLS_TPOFF32\0",
            "R_386_SIZE32\0", "R_386_TLS_GOTDESC\0", "R_386_TLS_DESC_CALL\0",
            "R_386_TLS_DESC\0", "R_386_IRELATIVE\0", "R_386_GOT32X\0",
        ));
    let ordinal = match rtype {
        R_386_NONE => 0,
        R_386_32 => 1,
        R_386_PC32 => 2,
        R_386_GOT32 => 3,
        R_386_PLT32 => 4,
        R_386_COPY => 5,
        R_386_GLOB_DAT => 6,
        R_386_JMP_SLOT => 7,
        R_386_RELATIVE => 8,
        R_386_GOTOFF => 9,
        R_386_GOTPC => 10,
        R_386_32PLT => 11,
        R_386_TLS_TPOFF => 12,
        R_386_TLS_IE => 13,
        R_386_TLS_GOTIE => 14,
        R_386_TLS_LE => 15,
        R_386_TLS_GD => 16,
        R_386_TLS_LDM => 17,
        R_386_16 => 18,
        R_386_PC16 => 19,
        R_386_8 => 20,
        R_386_PC8 => 21,
        R_386_TLS_GD_32 => 22,
        R_386_TLS_LDM_32 => 23,
        R_386_TLS_LDO_32 => 24,
        R_386_TLS_IE_32 => 25,
        R_386_TLS_LE_32 => 26,
        R_386_TLS_DTPMOD32 => 27,
        R_386_TLS_DTPOFF32 => 28,
        R_386_TLS_TPOFF32 => 29,
        R_386_SIZE32 => 30,
        R_386_TLS_GOTDESC => 31,
        R_386_TLS_DESC_CALL => 32,
        R_386_TLS_DESC => 33,
        R_386_IRELATIVE => 34,
        R_386_GOT32X => 35,
        other => return format!("relocation type {other}"),
    };
    NAMES.get(ordinal).map_or_else(|| format!("relocation type {rtype}"), str::to_owned)
}

/// Width of the implicit addend stored at an i386 REL relocation site.
/// Instruction-marker relocations do not occupy a field of their own.
pub fn i386_rel_addend_width(rtype: u32) -> Option<usize> {
    Some(match rtype {
        R_386_NONE | R_386_TLS_DESC_CALL | R_386_TLS_GD_PUSH | R_386_TLS_GD_POP | R_386_TLS_LDM_PUSH
        | R_386_TLS_LDM_POP => return None,
        R_386_8 | R_386_PC8 => 1,
        R_386_16 | R_386_PC16 => 2,
        _ => 4,
    })
}

/// Whether the instruction whose displacement an `R_386_GOT32(X)` field at
/// `r_offset` fills addresses through a base register (`foo@GOT(%ebx)`):
/// the field is then the slot's offset from `_GLOBAL_OFFSET_TABLE_`, and
/// otherwise — ModRM mod 00 with r/m 101, as lld reads it — the slot's
/// absolute address.
pub fn got32_has_base(section: &[u8], r_offset: u64) -> bool {
    let modrm = (r_offset as usize).checked_sub(1).and_then(|at| section.get(at));
    modrm.is_none_or(|modrm| modrm & 0xc7 != 0x05)
}

/// Whether initial-exec TLS bytes can be rewritten without a GOT slot.
pub fn ie_relaxable(bytes: &[u8], offset: u64, kind: u32) -> bool {
    let off = offset as usize;
    if off.checked_add(4).is_none_or(|end| end > bytes.len()) {
        return false;
    }
    if kind == R_386_TLS_IE && off >= 1 && bytes[off - 1] == 0xa1 {
        return true;
    }
    let Some(start) = off.checked_sub(2) else {
        return false;
    };
    let op = bytes[start];
    let modrm = bytes[start + 1];
    if matches!(kind, R_386_TLS_GOTIE | R_386_TLS_IE_32) {
        matches!(op, 0x8b | 0x03 | 0x2b) && modrm & 0xc0 == 0x80 && modrm & 7 != 4
    } else {
        matches!(op, 0x8b | 0x03) && modrm & 0xc7 == 5
    }
}

/// GNU rewrites a local GOT load with a displacement and base into LEA.
pub fn got32_relaxable(bytes: &[u8], offset: u64) -> bool {
    let Some(at) = (offset as usize).checked_sub(2) else { return false };
    bytes
        .get(at..at + 2)
        .is_some_and(|instruction| instruction[0] == 0x8b && instruction[1] & 0xc0 == 0x80 && instruction[1] & 7 != 4)
}

/// GNU assembler-approved GOT32X instruction rewrite, shared by scan and apply.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Got32Use {
    Slot,
    Lea,
    Immediate,
    Call,
    Jump,
}
#[inline]
pub fn got32_use(bytes: &[u8], offset: u64, pic: bool, kind: u32) -> Got32Use {
    if kind != R_386_GOT32X {
        return Got32Use::Slot;
    }
    let off = offset as usize;
    let Some(start) = off.checked_sub(2) else { return Got32Use::Slot };
    let Some(insn) = bytes.get(start..off) else { return Got32Use::Slot };
    if off.checked_add(4).is_none_or(|end| end > bytes.len()) {
        return Got32Use::Slot;
    }
    if bytes[off..off + 4] != [0; 4] {
        return Got32Use::Slot;
    }
    let (opcode, modrm) = (insn[0], insn[1]);
    let based = modrm & 0xc0 == 0x80 && modrm & 7 != 4;
    let absolute = modrm & 0xc7 == 5;
    if !based && !absolute {
        return Got32Use::Slot;
    }
    if kind == R_386_GOT32X {
        if opcode == 0xff {
            return match (modrm >> 3) & 7 {
                2 => Got32Use::Call,
                4 => Got32Use::Jump,
                _ => Got32Use::Slot,
            };
        }
        if !pic && matches!(opcode, 0x8b | 0x03 | 0x0b | 0x13 | 0x1b | 0x23 | 0x2b | 0x33 | 0x3b | 0x85) {
            return Got32Use::Immediate;
        }
    }
    if based && opcode == 0x8b { Got32Use::Lea } else { Got32Use::Slot }
}
