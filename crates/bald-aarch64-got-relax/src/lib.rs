//! AArch64 GOT-load relaxation, as lld and mold perform it.
//!
//! `adrp xN, :got:sym` then `ldr xN, [xN, :got_lo12:sym]` loads sym's address
//! from a GOT slot. When that address sits at a link-time distance from the
//! code — a defined, non-preemptible, non-IFUNC symbol inside the image —
//! `adrp xN, sym` then `add xN, xN, :lo12:sym` computes it without the slot
//! or the load. The scan leaves out the slot of a target whose every GOT
//! reference is such a pair, so the apply pass relaxes exactly the GOT
//! references whose target has no slot.
#![forbid(unsafe_code)]

use bald_elf_abi::Sym;
use bald_elf_types::{R_AARCH64_ADR_GOT_PAGE, R_AARCH64_LD64_GOT_LO12_NC, STT_GNU_IFUNC};
use bald_reloc_records::Relocations;

/// Whether the GOT load at relocation `index` needs no slot. `global` says
/// whether a global target is defined in the image at a link-time distance
/// from the code, not preemptible and not an IFUNC; with `None` the target is
/// the local `symbol`, which qualifies when defined, position-compatible and not an
/// IFUNC.
pub fn relaxed(
    relas: &Relocations<'_>,
    index: usize,
    section: &[u8],
    symbol: &Sym,
    global: Option<bool>,
    pic: bool,
) -> bool {
    global.unwrap_or_else(|| !symbol.is_undef() && (!pic || !symbol.is_abs()) && symbol.sym_type() != STT_GNU_IFUNC)
        && in_relaxable_pair(relas, index, section)
}

/// Whether relocation `index` is half of a relaxable pair: an ADR_GOT_PAGE
/// on an ADRP, followed in both the relocation list and the code by a
/// LD64_GOT_LO12_NC on a 64-bit LDR, against the same symbol with zero
/// addends, where the LDR loads into the register the ADRP wrote and it
/// addresses from.
fn in_relaxable_pair(relas: &Relocations<'_>, index: usize, section: &[u8]) -> bool {
    let start = match relas.get(index).map(|row| row.rtype()) {
        Some(R_AARCH64_ADR_GOT_PAGE) => index,
        Some(R_AARCH64_LD64_GOT_LO12_NC) if index > 0 => index - 1,
        _ => return false,
    };
    let (Some(page), Some(load)) = (relas.get(start), relas.get(start + 1)) else {
        return false;
    };
    let word = |at: u64| {
        let at = usize::try_from(at).ok()?;
        let bytes = section.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    };
    page.rtype() == R_AARCH64_ADR_GOT_PAGE
        && load.rtype() == R_AARCH64_LD64_GOT_LO12_NC
        && load.r_offset == page.r_offset.wrapping_add(4)
        && load.sym() == page.sym()
        && page.r_addend == 0
        && load.r_addend == 0
        && word(page.r_offset).zip(word(load.r_offset)).is_some_and(|(adrp, ldr)| got_load(adrp, ldr))
}

/// An ADRP/ADD pair LLD may replace with NOP/ADR, or its already-relaxed
/// ADRP/LDR GOT form. Inspect original bytes so both halves make the same
/// decision even after the first instruction has been rewritten.
/// Returns whether this is the first half and the pair's register.
pub fn adr_pair(relas: &Relocations<'_>, index: usize, section: &[u8], got: bool) -> Option<(bool, u32)> {
    use bald_elf_types::{R_AARCH64_ADD_ABS_LO12_NC, R_AARCH64_ADR_PREL_PG_HI21, R_AARCH64_ADR_PREL_PG_HI21_NC};
    let current = relas.get(index)?.rtype();
    let high = if got { R_AARCH64_ADR_GOT_PAGE } else { R_AARCH64_ADR_PREL_PG_HI21 };
    let low = if got { R_AARCH64_LD64_GOT_LO12_NC } else { R_AARCH64_ADD_ABS_LO12_NC };
    let first = current == high || !got && current == R_AARCH64_ADR_PREL_PG_HI21_NC;
    let start = if first {
        index
    } else if current == low {
        index.checked_sub(1)?
    } else {
        return None;
    };
    let page = relas.get(start)?;
    let add = relas.get(start + 1)?;
    if !(page.rtype() == high || !got && page.rtype() == R_AARCH64_ADR_PREL_PG_HI21_NC)
        || add.rtype() != low
        || add.r_offset.checked_sub(page.r_offset) != Some(4)
        || page.sym() != add.sym()
        || page.r_addend != 0
        || add.r_addend != 0
    {
        return None;
    }
    let at = usize::try_from(page.r_offset).ok()?;
    let bytes = section.get(at..at.checked_add(8)?)?;
    let page = u32::from_le_bytes(bytes[..4].try_into().ok()?);
    let add = u32::from_le_bytes(bytes[4..].try_into().ok()?);
    let register = page & 31;
    let valid = if got {
        got_load(page, add)
    } else {
        page & 0x9f00_0000 == 0x9000_0000
            && add & 0xffc0_0000 == 0x9100_0000
            && add & 31 == register
            && (add >> 5) & 31 == register
    };
    (valid && register != 31).then_some((first, register))
}

/// A standard initial-exec pair at relocation `index`. The caller already
/// has its position, so validation takes constant time without a search.
/// Both halves name the same `v+A` (GNU ld and lld relax that too).
pub fn tls_ie_pair(relas: &Relocations<'_>, index: usize, section: &[u8]) -> bool {
    use bald_elf_types::{R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC};
    let start = match relas.get(index).map(|r| r.rtype()) {
        Some(R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21) => index,
        Some(R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC) if index > 0 => index - 1,
        _ => return false,
    };
    let (Some(page), Some(load)) = (relas.get(start), relas.get(start + 1)) else {
        return false;
    };
    let offset = page.r_offset;
    let at = usize::try_from(offset).ok();
    page.rtype() == R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21
        && load.rtype() == R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC
        && load.r_offset == offset.wrapping_add(4)
        && page.sym() == load.sym()
        && page.r_addend == load.r_addend
        && at.and_then(|at| section.get(at..at.checked_add(8)?)).is_some_and(|bytes| {
            got_load(
                u32::from_le_bytes(bytes[..4].try_into().unwrap()),
                u32::from_le_bytes(bytes[4..].try_into().unwrap()),
            )
        })
}

/// `adrp xN, ...` then `ldr xN, [xN, #imm]` (64-bit, unsigned offset).
const fn got_load(adrp: u32, ldr: u32) -> bool {
    let register = ldr & 0x1f;
    adrp & 0x9f00_0000 == 0x9000_0000
        && ldr & 0xffc0_0000 == 0xf940_0000
        && adrp & 0x1f == register
        && (ldr >> 5) & 0x1f == register
}

/// The `add xN, xN, #:lo12:address` that replaces `ldr xN, [xN, ...]`.
pub const fn add_replacing(ldr: u32, address: u64) -> u32 {
    let register = ldr & 0x1f;
    0x9100_0000 | ((address as u32 & 0xfff) << 10) | (register << 5) | register
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_elf_abi::Rela;

    fn rela(offset: u64, rtype: u32, sym: u32, addend: i64) -> Rela {
        Rela { r_offset: offset, r_info: (u64::from(sym) << 32) | u64::from(rtype), r_addend: addend }
    }

    // adrp x3, 0; ldr x3, [x3]; adrp x1, 0; ldr x2, [x1]
    const CODE: [u8; 16] =
        [0x03, 0x00, 0x00, 0x90, 0x63, 0x00, 0x40, 0xf9, 0x01, 0x00, 0x00, 0x90, 0x22, 0x00, 0x40, 0xf9];

    #[test]
    fn only_a_matching_pair_relaxes() {
        let pair = [rela(0, R_AARCH64_ADR_GOT_PAGE, 7, 0), rela(4, R_AARCH64_LD64_GOT_LO12_NC, 7, 0)];
        assert!(in_relaxable_pair(&Relocations::Full(&pair), 0, &CODE));
        assert!(in_relaxable_pair(&Relocations::Full(&pair), 1, &CODE));
        // A different symbol, a nonzero addend, a gap, or an LDR into
        // another register keeps the slot.
        for broken in [
            [pair[0], rela(4, R_AARCH64_LD64_GOT_LO12_NC, 8, 0)],
            [rela(0, R_AARCH64_ADR_GOT_PAGE, 7, 8), pair[1]],
            [pair[0], rela(8, R_AARCH64_LD64_GOT_LO12_NC, 7, 0)],
        ] {
            assert!(!in_relaxable_pair(&Relocations::Full(&broken), 0, &CODE));
            assert!(!in_relaxable_pair(&Relocations::Full(&broken), 1, &CODE));
        }
        let other_register = [rela(8, R_AARCH64_ADR_GOT_PAGE, 7, 0), rela(12, R_AARCH64_LD64_GOT_LO12_NC, 7, 0)];
        assert!(!in_relaxable_pair(&Relocations::Full(&other_register), 0, &CODE));
        // A lone load, or a pair running off the section.
        assert!(!in_relaxable_pair(&Relocations::Full(&pair[1..]), 0, &CODE));
        assert!(!in_relaxable_pair(&Relocations::Full(&pair), 0, &CODE[..6]));
    }

    #[test]
    fn initial_exec_pair_at_the_end_of_the_offset_range_is_no_pair() {
        use bald_elf_types::{R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC};
        let pair = [
            rela(u64::MAX, R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, 7, 0),
            rela(3, R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC, 7, 0),
        ];
        assert!(!tls_ie_pair(&Relocations::Full(&pair), 0, &CODE));
        let pair =
            [rela(0, R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, 7, 0), rela(4, R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC, 7, 0)];
        assert!(tls_ie_pair(&Relocations::Full(&pair), 1, &CODE));
        // `:gottprel:v+8` on both halves is a pair; different addends not.
        let pair =
            [rela(0, R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, 7, 8), rela(4, R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC, 7, 8)];
        assert!(tls_ie_pair(&Relocations::Full(&pair), 0, &CODE));
        let pair = [pair[0], rela(4, R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC, 7, 0)];
        assert!(!tls_ie_pair(&Relocations::Full(&pair), 0, &CODE));
    }

    #[test]
    fn add_keeps_the_register_and_takes_the_low_twelve_bits() {
        // ldr x3, [x3, #8] becomes add x3, x3, #0x234.
        assert_eq!(add_replacing(0xf940_0463, 0x1234), 0x9108_d063);
    }
}

/// Relax a validated adjacent ADRP/ADD or already slot-free GOT pair to NOP/ADR.
/// Called for both halves: the second visit recognizes the rewritten pair.
pub fn adr_pair(dst: &mut [u8], (relas, index): (&Relocations<'_>, usize), target: i64, place: i64) -> bool {
    use bald_elf_types::{R_AARCH64_ADD_ABS_LO12_NC, R_AARCH64_ADR_PREL_PG_HI21};
    let Some(current) = relas.get(index) else {
        return false;
    };
    let high = matches!(current.rtype(), R_AARCH64_ADR_PREL_PG_HI21 | R_AARCH64_ADR_GOT_PAGE);
    let low = matches!(current.rtype(), R_AARCH64_ADD_ABS_LO12_NC | R_AARCH64_LD64_GOT_LO12_NC);
    if !high && !(low && index > 0) {
        return false;
    }
    let start = if high { index } else { index - 1 };
    let (Some(page), Some(lo)) = (relas.get(start), relas.get(start + 1)) else {
        return false;
    };
    if !matches!(
        (page.rtype(), lo.rtype()),
        (R_AARCH64_ADR_PREL_PG_HI21, R_AARCH64_ADD_ABS_LO12_NC) | (R_AARCH64_ADR_GOT_PAGE, R_AARCH64_LD64_GOT_LO12_NC)
    ) || page.sym() != lo.sym()
        || page.r_addend != lo.r_addend
        || page.r_offset.checked_add(4) != Some(lo.r_offset)
    {
        return false;
    }
    let Ok(at) = usize::try_from(page.r_offset) else {
        return false;
    };
    let Some(bytes) = at.checked_add(8).and_then(|end| dst.get_mut(at..end)) else {
        return false;
    };
    let page_word = u32::from_le_bytes(bytes[..4].try_into().unwrap());
    let low_word = u32::from_le_bytes(bytes[4..].try_into().unwrap());
    if !high {
        return page_word == 0xd503_201f && low_word & 0x9f00_0000 == 0x1000_0000;
    }
    let register = page_word & 31;
    let pair = if lo.rtype() == R_AARCH64_ADD_ABS_LO12_NC {
        low_word & 0xffc0_0000 == 0x9100_0000 && low_word & 31 == register && (low_word >> 5) & 31 == register
    } else {
        got_load(page_word, low_word)
    };
    let delta = target.wrapping_sub(place.wrapping_add(4));
    if page_word & 0x9f00_0000 != 0x9000_0000 || !pair || !(-(1 << 20)..(1 << 20)).contains(&delta) {
        return false;
    }
    let adr = 0x1000_0000 | register | ((delta as u32 & 3) << 29) | (((delta as u32 >> 2) & 0x7ffff) << 5);
    bytes[..4].copy_from_slice(&0xd503_201fu32.to_le_bytes());
    bytes[4..].copy_from_slice(&adr.to_le_bytes());
    true
}

#[cfg(test)]
mod adr_tests {
    use super::adr_pair;
    use bald_elf_abi::Rela;
    use bald_elf_types::{R_AARCH64_ADD_ABS_LO12_NC, R_AARCH64_ADR_PREL_PG_HI21};
    use bald_reloc_records::Relocations;
    #[test]
    fn adjacent_pair_uses_the_second_instruction_pc_and_checks_its_shape_and_reach() {
        let records = [
            Rela { r_offset: 0, r_info: (7 << 32) | u64::from(R_AARCH64_ADR_PREL_PG_HI21), r_addend: 0 },
            Rela { r_offset: 4, r_info: (7 << 32) | u64::from(R_AARCH64_ADD_ABS_LO12_NC), r_addend: 0 },
        ];
        let relas = Relocations::Full(&records);
        let pair = |lo: u32| {
            let mut bytes = [0u8; 8];
            bytes[..4].copy_from_slice(&0x9000_0003u32.to_le_bytes());
            bytes[4..].copy_from_slice(&lo.to_le_bytes());
            bytes
        };
        let mut bytes = pair(0x9100_0063);
        assert!(adr_pair(&mut bytes, (&relas, 0), 0x2008, 0x2000));
        assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()), 0xd503_201f);
        assert_eq!(u32::from_le_bytes(bytes[4..].try_into().unwrap()), 0x1000_0023);
        assert!(adr_pair(&mut bytes, (&relas, 1), 0x2008, 0x2004));
        assert!(!adr_pair(&mut pair(0x9100_0043), (&relas, 0), 0x2008, 0x2000));
        assert!(!adr_pair(&mut pair(0x9100_0063), (&relas, 0), 0x102004, 0x2000));
    }
}
