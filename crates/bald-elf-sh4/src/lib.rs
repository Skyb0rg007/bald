//! SuperH SH-4 (EM_SH, little-endian ELFCLASS32) definitions.
//!
//! SH-4 relocations are RELA in form but not in practice: objects store the
//! addend in the relocated word and leave `r_addend` zero, and GNU ld and
//! mold both read it from there. Dynamic relocations follow the ordinary
//! RELA convention. Only the types listed in [`addend_in_place`] carry such an
//! addend. Relaxable `R_SH_IND12W` branches use the explicit RELA addend;
//! the other relaxation-support instructions keep their displacement in place.

pub const R_SH_NONE: u32 = 0;
pub const R_SH_DIR32: u32 = 1;
pub const R_SH_REL32: u32 = 2;
pub const R_SH_DIR8WPN: u32 = 3;
pub const R_SH_IND12W: u32 = 4;
pub const R_SH_DIR8WPL: u32 = 5;
pub const R_SH_DIR8WPZ: u32 = 6;

/// Assembler bookkeeping for optional relaxation; with unchanged code these
/// relocations have no effect (including SWITCH table adjustment markers).
pub const fn relaxation_marker(rtype: u32) -> bool {
    matches!(rtype, 22..=32)
}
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
pub(crate) const R_SH_GOTPLT32: u32 = 168;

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
    // Every number binutils names, as its readelf spells them.
    match rtype {
        0 => "R_SH_NONE",
        1 => "R_SH_DIR32",
        2 => "R_SH_REL32",
        3 => "R_SH_DIR8WPN",
        4 => "R_SH_IND12W",
        5 => "R_SH_DIR8WPL",
        6 => "R_SH_DIR8WPZ",
        7 => "R_SH_DIR8BP",
        8 => "R_SH_DIR8W",
        9 => "R_SH_DIR8L",
        10 => "R_SH_LOOP_START",
        11 => "R_SH_LOOP_END",
        22 => "R_SH_GNU_VTINHERIT",
        23 => "R_SH_GNU_VTENTRY",
        24 => "R_SH_SWITCH8",
        25 => "R_SH_SWITCH16",
        26 => "R_SH_SWITCH32",
        27 => "R_SH_USES",
        28 => "R_SH_COUNT",
        29 => "R_SH_ALIGN",
        30 => "R_SH_CODE",
        31 => "R_SH_DATA",
        32 => "R_SH_LABEL",
        33 => "R_SH_DIR16",
        34 => "R_SH_DIR8",
        35 => "R_SH_DIR8UL",
        36 => "R_SH_DIR8UW",
        37 => "R_SH_DIR8U",
        38 => "R_SH_DIR8SW",
        39 => "R_SH_DIR8S",
        40 => "R_SH_DIR4UL",
        41 => "R_SH_DIR4UW",
        42 => "R_SH_DIR4U",
        43 => "R_SH_PSHA",
        44 => "R_SH_PSHL",
        45 => "R_SH_DIR5U",
        46 => "R_SH_DIR6U",
        47 => "R_SH_DIR6S",
        48 => "R_SH_DIR10S",
        49 => "R_SH_DIR10SW",
        50 => "R_SH_DIR10SL",
        51 => "R_SH_DIR10SQ",
        53 => "R_SH_DIR16S",
        144 => "R_SH_TLS_GD_32",
        145 => "R_SH_TLS_LD_32",
        146 => "R_SH_TLS_LDO_32",
        147 => "R_SH_TLS_IE_32",
        148 => "R_SH_TLS_LE_32",
        149 => "R_SH_TLS_DTPMOD32",
        150 => "R_SH_TLS_DTPOFF32",
        151 => "R_SH_TLS_TPOFF32",
        160 => "R_SH_GOT32",
        161 => "R_SH_PLT32",
        162 => "R_SH_COPY",
        163 => "R_SH_GLOB_DAT",
        164 => "R_SH_JMP_SLOT",
        165 => "R_SH_RELATIVE",
        166 => "R_SH_GOTOFF",
        167 => "R_SH_GOTPC",
        168 => "R_SH_GOTPLT32",
        169 => "R_SH_GOT_LOW16",
        170 => "R_SH_GOT_MEDLOW16",
        171 => "R_SH_GOT_MEDHI16",
        172 => "R_SH_GOT_HI16",
        173 => "R_SH_GOTPLT_LOW16",
        174 => "R_SH_GOTPLT_MEDLOW16",
        175 => "R_SH_GOTPLT_MEDHI16",
        176 => "R_SH_GOTPLT_HI16",
        177 => "R_SH_PLT_LOW16",
        178 => "R_SH_PLT_MEDLOW16",
        179 => "R_SH_PLT_MEDHI16",
        180 => "R_SH_PLT_HI16",
        181 => "R_SH_GOTOFF_LOW16",
        182 => "R_SH_GOTOFF_MEDLOW16",
        183 => "R_SH_GOTOFF_MEDHI16",
        184 => "R_SH_GOTOFF_HI16",
        185 => "R_SH_GOTPC_LOW16",
        186 => "R_SH_GOTPC_MEDLOW16",
        187 => "R_SH_GOTPC_MEDHI16",
        188 => "R_SH_GOTPC_HI16",
        189 => "R_SH_GOT10BY4",
        190 => "R_SH_GOTPLT10BY4",
        191 => "R_SH_GOT10BY8",
        192 => "R_SH_GOTPLT10BY8",
        193 => "R_SH_COPY64",
        194 => "R_SH_GLOB_DAT64",
        195 => "R_SH_JMP_SLOT64",
        196 => "R_SH_RELATIVE64",
        201 => "R_SH_GOT20",
        202 => "R_SH_GOTOFF20",
        203 => "R_SH_GOTFUNCDESC",
        204 => "R_SH_GOTFUNCDESC20",
        205 => "R_SH_GOTOFFFUNCDESC",
        206 => "R_SH_GOTOFFFUNCDESC20",
        207 => "R_SH_FUNCDESC",
        208 => "R_SH_FUNCDESC_VALUE",
        242 => "R_SH_SHMEDIA_CODE",
        243 => "R_SH_PT_16",
        244 => "R_SH_IMMS16",
        245 => "R_SH_IMMU16",
        246 => "R_SH_IMM_LOW16",
        247 => "R_SH_IMM_LOW16_PCREL",
        248 => "R_SH_IMM_MEDLOW16",
        249 => "R_SH_IMM_MEDLOW16_PCREL",
        250 => "R_SH_IMM_MEDHI16",
        251 => "R_SH_IMM_MEDHI16_PCREL",
        252 => "R_SH_IMM_HI16",
        253 => "R_SH_IMM_HI16_PCREL",
        254 => "R_SH_64",
        255 => "R_SH_64_PCREL",
        other => return format!("R_SH_<{other}>"),
    }
    .into()
}

/// The SH processor variant an ELF header names (`EF_SH_MACH_MASK`).
pub(crate) const EF_SH_MACH_MASK: u32 = 0x1f;
/// FDPIC, the no-MMU ABI with function descriptors: a different ABI.
pub(crate) const EF_SH_FDPIC: u32 = 0x8000;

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
            return Err(format!("SH processor variant {mach:#x} is incompatible with the other inputs"));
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
