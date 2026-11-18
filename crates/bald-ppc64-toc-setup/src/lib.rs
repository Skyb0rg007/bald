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
    let Some((first, high)) = matching_pair::<A>(dst, relas, index, is_toc) else {
        return false;
    };
    if high {
        let one = read32::<A>(dst, first);
        write32::<A>(dst, first, LIS_R2 | (one & 0xffff));
    }
    true
}

/// Whether `relas[index]` is one of the pair [`absolute_pair`] rewrites in
/// `section` (the input's bytes). GNU's `--emit-relocs` then records
/// `R_PPC64_ADDR16_HA`/`_LO` against `.TOC.` with no addend in its place.
pub fn rewritten<A: Abi>(section: &[u8], relas: Relocations<'_>, index: usize, is_toc: impl Fn(u32) -> bool) -> bool {
    matching_pair::<A>(section, relas, index, is_toc).is_some()
}

/// The pair's first instruction offset, and whether `index` is its `HA`.
fn matching_pair<A: Abi>(
    bytes: &[u8],
    relas: Relocations<'_>,
    index: usize,
    is_toc: impl Fn(u32) -> bool,
) -> Option<(usize, bool)> {
    let rela = relas.get(index)?;
    let high = match rela.rtype() {
        R_PPC64_REL16_HA => index,
        R_PPC64_REL16_LO if index > 0 => index - 1,
        _ => return None,
    };
    let (ha, lo) = (relas.get(high)?, relas.get(high + 1)?);
    if ha.rtype() != R_PPC64_REL16_HA
        || lo.rtype() != R_PPC64_REL16_LO
        || ha.sym() != lo.sym()
        || lo.r_offset != ha.r_offset + 4
        || (ha.r_addend, lo.r_addend) != (0, 4)
        || !is_toc(ha.sym())
    {
        return None;
    }
    let first = insn(ha.r_offset as usize);
    if bytes.len() < first + 8 {
        return None;
    }
    let (one, two) = (read32::<A>(bytes, first), read32::<A>(bytes, first + 4));
    (matches!(one & 0xffff_0000, ADDIS_R2_R12 | LIS_R2) && two & 0xffff_0000 == ADDI_R2_R2)
        .then_some((first, index == high))
}
