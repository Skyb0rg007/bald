//! x86-64 relocation names for diagnostics, kept out of `bald-elf`, whose
//! size the targets share.

use bald_elf::*;

/// An x86-64 relocation's name.
pub fn rtype_name(rtype: u32) -> String {
    match rtype {
        R_X86_64_NONE => "R_X86_64_NONE".into(),
        R_X86_64_64 => "R_X86_64_64".into(),
        R_X86_64_PC32 => "R_X86_64_PC32".into(),
        R_X86_64_GOT32 => "R_X86_64_GOT32".into(),
        R_X86_64_PLT32 => "R_X86_64_PLT32".into(),
        R_X86_64_GOTPCREL => "R_X86_64_GOTPCREL".into(),
        R_X86_64_32 => "R_X86_64_32".into(),
        R_X86_64_32S => "R_X86_64_32S".into(),
        R_X86_64_16 => "R_X86_64_16".into(),
        R_X86_64_PC16 => "R_X86_64_PC16".into(),
        R_X86_64_8 => "R_X86_64_8".into(),
        R_X86_64_PC8 => "R_X86_64_PC8".into(),
        R_X86_64_PC64 => "R_X86_64_PC64".into(),
        R_X86_64_GOTPC32 => "R_X86_64_GOTPC32".into(),
        R_X86_64_GOTOFF64 => "R_X86_64_GOTOFF64".into(),
        R_X86_64_GOT64 => "R_X86_64_GOT64".into(),
        R_X86_64_GOTPC64 => "R_X86_64_GOTPC64".into(),
        R_X86_64_PLTOFF64 => "R_X86_64_PLTOFF64".into(),
        R_X86_64_GOTPCRELX => "R_X86_64_GOTPCRELX".into(),
        R_X86_64_REX_GOTPCRELX => "R_X86_64_REX_GOTPCRELX".into(),
        R_X86_64_CODE_4_GOTPCRELX => "R_X86_64_CODE_4_GOTPCRELX".into(),
        R_X86_64_CODE_4_GOTTPOFF => "R_X86_64_CODE_4_GOTTPOFF".into(),
        R_X86_64_CODE_4_GOTPC32_TLSDESC => "R_X86_64_CODE_4_GOTPC32_TLSDESC".into(),
        R_X86_64_CODE_5_GOTPCRELX => "R_X86_64_CODE_5_GOTPCRELX".into(),
        R_X86_64_CODE_5_GOTTPOFF => "R_X86_64_CODE_5_GOTTPOFF".into(),
        R_X86_64_CODE_5_GOTPC32_TLSDESC => "R_X86_64_CODE_5_GOTPC32_TLSDESC".into(),
        R_X86_64_CODE_6_GOTPCRELX => "R_X86_64_CODE_6_GOTPCRELX".into(),
        R_X86_64_CODE_6_GOTTPOFF => "R_X86_64_CODE_6_GOTTPOFF".into(),
        R_X86_64_CODE_6_GOTPC32_TLSDESC => "R_X86_64_CODE_6_GOTPC32_TLSDESC".into(),
        R_X86_64_DTPOFF64 => "R_X86_64_DTPOFF64".into(),
        R_X86_64_TPOFF64 => "R_X86_64_TPOFF64".into(),
        R_X86_64_TLSGD => "R_X86_64_TLSGD".into(),
        R_X86_64_TLSLD => "R_X86_64_TLSLD".into(),
        R_X86_64_DTPOFF32 => "R_X86_64_DTPOFF32".into(),
        R_X86_64_GOTTPOFF => "R_X86_64_GOTTPOFF".into(),
        R_X86_64_TPOFF32 => "R_X86_64_TPOFF32".into(),
        R_X86_64_GOTPC32_TLSDESC => "R_X86_64_GOTPC32_TLSDESC".into(),
        R_X86_64_TLSDESC_CALL => "R_X86_64_TLSDESC_CALL".into(),
        n => format!("R_X86_64_<{n}>"),
    }
}
