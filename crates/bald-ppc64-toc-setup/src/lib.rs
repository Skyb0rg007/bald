//! GNU ld's absolute TOC setup for ELFv2 global entries in non-PIC output.
#![forbid(clippy::pub_use)]
use bald_elf_ppc64::field::{insn, read32, write32};
use bald_elf_ppc64::{Abi, R_PPC64_REL16_HA, R_PPC64_REL16_LO};
use bald_reloc_records::Relocations;

const ADDIS_R2_R12: u32 = 0x3c4c_0000;
const LIS_R2: u32 = 0x3c40_0000;
const ADDI_R2_R2: u32 = 0x3842_0000;

/// GNU ld writes a non-PIC global entry's `addis r2,r12,.TOC.-0b@ha;
/// addi r2,r2,.TOC.-0b@l` as `lis r2,.TOC.@ha; addi r2,r2,.TOC.@l`, which
/// reaches a TOC however far from the code. Whether `relas[index]` is one
/// of such a pair, whose relocations then take `.TOC.` itself; at the
/// pair's `HA` this rewrites the `addis`. `is_toc` names `.TOC.` by symbol.
pub fn absolute_pair<A: Abi>(
    dst: &mut [u8],
    relas: Relocations<'_>,
    index: usize,
    is_toc: impl Fn(u32) -> bool,
) -> bool {
    let Some(rela) = relas.get(index) else {
        return false;
    };
    let high = match rela.rtype() {
        R_PPC64_REL16_HA => index,
        R_PPC64_REL16_LO if index > 0 => index - 1,
        _ => return false,
    };
    let (Some(ha), Some(lo)) = (relas.get(high), relas.get(high + 1)) else {
        return false;
    };
    if ha.rtype() != R_PPC64_REL16_HA
        || lo.rtype() != R_PPC64_REL16_LO
        || ha.sym() != lo.sym()
        || lo.r_offset != ha.r_offset + 4
        || (ha.r_addend, lo.r_addend) != (0, 4)
        || !is_toc(ha.sym())
    {
        return false;
    }
    let first = insn(ha.r_offset as usize);
    if dst.len() < first + 8 {
        return false;
    }
    let (one, two) = (read32::<A>(dst, first), read32::<A>(dst, first + 4));
    if !matches!(one & 0xffff_0000, ADDIS_R2_R12 | LIS_R2) || two & 0xffff_0000 != ADDI_R2_R2 {
        return false;
    }
    if index == high {
        write32::<A>(dst, first, LIS_R2 | (one & 0xffff));
    }
    true
}
