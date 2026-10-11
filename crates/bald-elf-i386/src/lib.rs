//! i386 relocation names for diagnostics and REL addend widths, kept out
//! of `bald-elf-types`, whose size the targets share.

use bald_elf_types::{
    R_386_8, R_386_16, R_386_32, R_386_32PLT, R_386_COPY, R_386_GLOB_DAT, R_386_GOT32,
    R_386_GOT32X, R_386_GOTOFF, R_386_GOTPC, R_386_IRELATIVE, R_386_JMP_SLOT, R_386_NONE,
    R_386_PC8, R_386_PC16, R_386_PC32, R_386_PLT32, R_386_RELATIVE, R_386_SIZE32, R_386_TLS_DESC,
    R_386_TLS_DESC_CALL, R_386_TLS_DTPMOD32, R_386_TLS_DTPOFF32, R_386_TLS_GD, R_386_TLS_GD_32,
    R_386_TLS_GD_POP, R_386_TLS_GD_PUSH, R_386_TLS_GOTDESC, R_386_TLS_GOTIE, R_386_TLS_IE,
    R_386_TLS_IE_32, R_386_TLS_LDM, R_386_TLS_LDM_32, R_386_TLS_LDM_POP, R_386_TLS_LDM_PUSH,
    R_386_TLS_LDO_32, R_386_TLS_LE, R_386_TLS_LE_32, R_386_TLS_TPOFF, R_386_TLS_TPOFF32,
};

/// An i386 relocation's name. The numbers overlap x86-64's — `R_386_32` is
/// 1, which is `R_X86_64_64` — so a diagnostic that used the wrong table
/// named a relocation the object does not contain.
pub fn rtype_name(rtype: u32) -> String {
    match rtype {
        R_386_NONE => "R_386_NONE",
        R_386_32 => "R_386_32",
        R_386_PC32 => "R_386_PC32",
        R_386_GOT32 => "R_386_GOT32",
        R_386_PLT32 => "R_386_PLT32",
        R_386_COPY => "R_386_COPY",
        R_386_GLOB_DAT => "R_386_GLOB_DAT",
        R_386_JMP_SLOT => "R_386_JMP_SLOT",
        R_386_RELATIVE => "R_386_RELATIVE",
        R_386_GOTOFF => "R_386_GOTOFF",
        R_386_GOTPC => "R_386_GOTPC",
        R_386_32PLT => "R_386_32PLT",
        R_386_TLS_TPOFF => "R_386_TLS_TPOFF",
        R_386_TLS_IE => "R_386_TLS_IE",
        R_386_TLS_GOTIE => "R_386_TLS_GOTIE",
        R_386_TLS_LE => "R_386_TLS_LE",
        R_386_TLS_GD => "R_386_TLS_GD",
        R_386_TLS_LDM => "R_386_TLS_LDM",
        R_386_16 => "R_386_16",
        R_386_PC16 => "R_386_PC16",
        R_386_8 => "R_386_8",
        R_386_PC8 => "R_386_PC8",
        R_386_TLS_GD_32 => "R_386_TLS_GD_32",
        R_386_TLS_LDM_32 => "R_386_TLS_LDM_32",
        R_386_TLS_LDO_32 => "R_386_TLS_LDO_32",
        R_386_TLS_IE_32 => "R_386_TLS_IE_32",
        R_386_TLS_LE_32 => "R_386_TLS_LE_32",
        R_386_TLS_DTPMOD32 => "R_386_TLS_DTPMOD32",
        R_386_TLS_DTPOFF32 => "R_386_TLS_DTPOFF32",
        R_386_TLS_TPOFF32 => "R_386_TLS_TPOFF32",
        R_386_SIZE32 => "R_386_SIZE32",
        R_386_TLS_GOTDESC => "R_386_TLS_GOTDESC",
        R_386_TLS_DESC_CALL => "R_386_TLS_DESC_CALL",
        R_386_TLS_DESC => "R_386_TLS_DESC",
        R_386_IRELATIVE => "R_386_IRELATIVE",
        R_386_GOT32X => "R_386_GOT32X",
        other => return format!("relocation type {other}"),
    }
    .into()
}

/// Width of the implicit addend stored at an i386 REL relocation site.
/// Instruction-marker relocations do not occupy a field of their own.
pub fn i386_rel_addend_width(rtype: u32) -> Option<usize> {
    Some(match rtype {
        R_386_NONE | R_386_TLS_DESC_CALL | R_386_TLS_GD_PUSH | R_386_TLS_GD_POP
        | R_386_TLS_LDM_PUSH | R_386_TLS_LDM_POP => return None,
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
    let modrm = (r_offset as usize)
        .checked_sub(1)
        .and_then(|at| section.get(at));
    modrm.is_none_or(|modrm| modrm & 0xc7 != 0x05)
}
