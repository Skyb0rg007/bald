//! SuperH SH-4 (EM_SH, little-endian ELFCLASS32) definitions.
//!
//! SH-4 relocations are RELA in form but not in practice: objects store the
//! addend in the relocated word and leave `r_addend` zero, and GNU ld and
//! mold both read it from there. Dynamic relocations follow the ordinary
//! RELA convention. Only the types listed in [`addend_in_place`] carry such an
//! addend; for every other type the addend is zero, whatever `r_addend` says.

pub const EM_SH: u16 = 42;

pub const R_SH_NONE: u32 = 0;
pub const R_SH_DIR32: u32 = 1;
pub const R_SH_REL32: u32 = 2;
pub const R_SH_DIR8WPN: u32 = 3;
pub const R_SH_IND12W: u32 = 4;
pub const R_SH_DIR8WPL: u32 = 5;
pub const R_SH_DIR8WPZ: u32 = 6;
pub const R_SH_DIR8BP: u32 = 7;
pub const R_SH_DIR8W: u32 = 8;
pub const R_SH_DIR8L: u32 = 9;
pub const R_SH_TLS_GD_32: u32 = 144;
pub const R_SH_TLS_LD_32: u32 = 145;
pub const R_SH_TLS_LDO_32: u32 = 146;
pub const R_SH_TLS_IE_32: u32 = 147;
pub const R_SH_TLS_LE_32: u32 = 148;
pub const R_SH_TLS_DTPMOD32: u32 = 149;
pub const R_SH_TLS_DTPOFF32: u32 = 150;
pub const R_SH_TLS_TPOFF32: u32 = 151;
pub const R_SH_GOT32: u32 = 160;
pub const R_SH_PLT32: u32 = 161;
pub const R_SH_COPY: u32 = 162;
pub const R_SH_GLOB_DAT: u32 = 163;
pub const R_SH_JMP_SLOT: u32 = 164;
pub const R_SH_RELATIVE: u32 = 165;
pub const R_SH_GOTOFF: u32 = 166;
pub const R_SH_GOTPC: u32 = 167;
pub const R_SH_GOTPLT32: u32 = 168;

/// Whether an object's relocation of this type keeps its addend in the
/// 32-bit word it relocates (mold's `get_addend` list for sh4).
pub const fn addend_in_place(rtype: u32) -> bool {
    matches!(
        rtype,
        R_SH_DIR32
            | R_SH_REL32
            | R_SH_TLS_GD_32
            | R_SH_TLS_LD_32
            | R_SH_TLS_LDO_32
            | R_SH_TLS_IE_32
            | R_SH_TLS_LE_32
            | R_SH_TLS_DTPMOD32
            | R_SH_TLS_DTPOFF32
            | R_SH_TLS_TPOFF32
            | R_SH_GOT32
            | R_SH_PLT32
            | R_SH_GOTOFF
            | R_SH_GOTPC
            | R_SH_GOTPLT32
    )
}

/// An SH relocation's name, for diagnostics.
pub fn rtype_name(rtype: u32) -> String {
    match rtype {
        R_SH_NONE => "R_SH_NONE",
        R_SH_DIR32 => "R_SH_DIR32",
        R_SH_REL32 => "R_SH_REL32",
        R_SH_DIR8WPN => "R_SH_DIR8WPN",
        R_SH_IND12W => "R_SH_IND12W",
        R_SH_DIR8WPL => "R_SH_DIR8WPL",
        R_SH_DIR8WPZ => "R_SH_DIR8WPZ",
        R_SH_DIR8BP => "R_SH_DIR8BP",
        R_SH_DIR8W => "R_SH_DIR8W",
        R_SH_DIR8L => "R_SH_DIR8L",
        R_SH_TLS_GD_32 => "R_SH_TLS_GD_32",
        R_SH_TLS_LD_32 => "R_SH_TLS_LD_32",
        R_SH_TLS_LDO_32 => "R_SH_TLS_LDO_32",
        R_SH_TLS_IE_32 => "R_SH_TLS_IE_32",
        R_SH_TLS_LE_32 => "R_SH_TLS_LE_32",
        R_SH_TLS_DTPMOD32 => "R_SH_TLS_DTPMOD32",
        R_SH_TLS_DTPOFF32 => "R_SH_TLS_DTPOFF32",
        R_SH_TLS_TPOFF32 => "R_SH_TLS_TPOFF32",
        R_SH_GOT32 => "R_SH_GOT32",
        R_SH_PLT32 => "R_SH_PLT32",
        R_SH_COPY => "R_SH_COPY",
        R_SH_GLOB_DAT => "R_SH_GLOB_DAT",
        R_SH_JMP_SLOT => "R_SH_JMP_SLOT",
        R_SH_RELATIVE => "R_SH_RELATIVE",
        R_SH_GOTOFF => "R_SH_GOTOFF",
        R_SH_GOTPC => "R_SH_GOTPC",
        R_SH_GOTPLT32 => "R_SH_GOTPLT32",
        other => return format!("relocation type {other}"),
    }
    .into()
}

/// The SH processor variant an ELF header names (`EF_SH_MACH_MASK`).
pub const EF_SH_MACH_MASK: u32 = 0x1f;
/// FDPIC, the no-MMU ABI with function descriptors: a different ABI.
pub const EF_SH_FDPIC: u32 = 0x8000;

/// Each variant GNU ld knows, with the set of variants able to run its code
/// (bit `i` stands for `VARIANTS[i]`). bfd merges by intersecting these run
/// sets and names the variant whose run set is the intersection; the table
/// was read back from `sh4-linux-gnu-ld -r` on every pair of variants.
const VARIANTS: [(u32, u32); 20] = [
    (1, 0xfffff),  // sh1
    (2, 0xffffe),  // sh2
    (3, 0x01af4),  // sh3
    (4, 0x00038),  // sh-dsp
    (5, 0x00030),  // sh3-dsp
    (6, 0x00020),  // sh4al-dsp
    (8, 0x002c0),  // sh3e
    (9, 0x00280),  // sh4
    (11, 0xc07c0), // sh2e
    (12, 0x00200), // sh4a
    (13, 0x00400), // sh2a
    (16, 0x01aa0), // sh4-nofpu
    (17, 0x01220), // sh4a-nofpu
    (18, 0x03aa0), // sh4-nommu-nofpu
    (19, 0x04400), // sh2a-nofpu
    (20, 0x0baf4), // sh3-nommu
    (21, 0x57ea0), // sh2a-nofpu-or-sh4-nommu-nofpu
    (22, 0xffef4), // sh2a-nofpu-or-sh3-nommu
    (23, 0x40680), // sh2a-or-sh4
    (24, 0xc06c0), // sh2a-or-sh3e
];

/// Merge the objects' e_flags as GNU ld does: the output names the variant
/// that runs exactly what every input runs on (mold writes 0). Inputs with
/// no common processor, and FDPIC objects, are refused.
pub fn merge_eflags(flags: impl IntoIterator<Item = u32>) -> Result<u32, String> {
    let mut runs_on = None::<u32>;
    for flag in flags {
        if flag & EF_SH_FDPIC != 0 {
            return Err("SH FDPIC objects are not supported".into());
        }
        // EF_SH_UNKNOWN merges as sh1, as bfd treats it.
        let mach = (flag & EF_SH_MACH_MASK).max(1);
        let Some(&(_, set)) = VARIANTS.iter().find(|v| v.0 == mach) else {
            return Err(format!("unknown SH processor variant {mach:#x} in e_flags"));
        };
        let merged = runs_on.unwrap_or(u32::MAX) & set;
        if merged == 0 {
            return Err(format!(
                "SH processor variant {mach:#x} is incompatible with the other inputs"
            ));
        }
        runs_on = Some(merged);
    }
    let Some(runs_on) = runs_on else {
        return Ok(0);
    };
    VARIANTS
        .iter()
        .find(|v| v.1 == runs_on)
        .map(|v| v.0)
        .ok_or_else(|| "SH inputs merge to no processor variant".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_like_gnu_ld() {
        assert_eq!(merge_eflags([1, 2]), Ok(2));
        assert_eq!(merge_eflags([1, 9, 3]), Ok(9));
        assert_eq!(merge_eflags([8, 16]), Ok(9));
        assert_eq!(merge_eflags([22, 11, 9]), Ok(9));
        assert_eq!(merge_eflags([1, 2, 11, 22, 23, 24]), Ok(23));
        assert_eq!(merge_eflags([21, 20]), Ok(18));
        assert_eq!(merge_eflags([]), Ok(0));
        assert_eq!(merge_eflags([0]), Ok(1));
        assert!(merge_eflags([9, 13]).is_err());
        assert!(merge_eflags([7]).is_err());
        assert!(merge_eflags([9 | EF_SH_FDPIC]).is_err());
    }
}
