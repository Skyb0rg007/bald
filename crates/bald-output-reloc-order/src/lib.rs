//! Runtime relocation order: resolvers may read slots filled by earlier records.
use bald_elf_abi::Sym;
use bald_elf_types::{Arch, SHN_UNDEF, STT_GNU_IFUNC};

struct Order<'a> {
    relative: u32,
    irelative: u32,
    auth_irelative: u32,
    symbols: &'a [Sym],
    lld: bool,
    combine: bool,
}

pub fn sort(bytes: &mut [u8], arch: Arch, symbols: &[Sym], lld: bool, combine: bool) {
    let irelative = bald_elf_arch_dynamic::r_irelative(arch);
    let order = Order {
        relative: bald_elf_arch_dynamic::r_relative(arch),
        irelative,
        auth_irelative: if arch.is_aarch64() { 1044 } else { irelative },
        symbols,
        lld,
        combine,
    };
    // Dynamic records are staged little-endian, even for a big-endian target;
    // their owner swaps the complete table after ordering. Constant widths let
    // LLVM use direct integer loads in the repeatedly evaluated key.
    match arch.reloc_entry_size() {
        8 => records::<8, 4, false>(bytes, &order),
        12 => records::<12, 4, false>(bytes, &order),
        16 => records::<16, 8, false>(bytes, &order),
        24 => records::<24, 8, false>(bytes, &order),
        _ => unreachable!("ELF relocation record size"),
    }
}

fn records<const N: usize, const WIDTH: usize, const BIG: bool>(bytes: &mut [u8], order: &Order<'_>) {
    let key = |record: &[u8; N]| {
        let word = |at: usize| {
            if WIDTH == 4 {
                let bytes = record[at..at + 4].try_into().unwrap();
                u64::from(if BIG { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) })
            } else {
                let bytes = record[at..at + 8].try_into().unwrap();
                if BIG { u64::from_be_bytes(bytes) } else { u64::from_le_bytes(bytes) }
            }
        };
        let offset = word(0);
        let info = word(WIDTH);
        let (symbol, kind) = if WIDTH == 4 { (info >> 8, info as u32 & 255) } else { (info >> 32, info as u32) };
        let category = if kind == order.irelative || kind == order.auth_irelative {
            3
        } else if !order.lld
            && order
                .symbols
                .get(symbol as usize)
                .is_some_and(|sym| sym.sym_type() == STT_GNU_IFUNC && sym.st_shndx != SHN_UNDEF)
        {
            2
        } else if kind == order.relative {
            0
        } else {
            1
        };
        if order.lld && order.combine { (category, symbol, offset) } else { (category, 0, 0) }
    };
    let (records, remainder) = bytes.as_chunks_mut::<N>();
    debug_assert!(remainder.is_empty());
    if !records.is_sorted_by_key(&key) {
        // Each key reads the symbol table: compute it once per record, and
        // sort in parallel. The index breaks ties, so the order is stable,
        // as GNU ordering requires. Gathering into a copy keeps the
        // permutation parallel; applying it in place walks cycles serially.
        use rayon::prelude::*;
        let mut keyed: Vec<_> = records.par_iter().enumerate().map(|(index, record)| (key(record), index)).collect();
        keyed.par_sort_unstable();
        let sorted: Vec<[u8; N]> = keyed.par_iter().map(|&(_, index)| records[index]).collect();
        records.par_iter_mut().zip(sorted).for_each(|(record, sorted)| *record = sorted);
    }
}

#[cfg(test)]
mod tests {
    use super::{Order, records};

    #[test]
    fn elf64_rel_decoder_retains_both_byte_orders() {
        for big in [false, true] {
            let order = Order { relative: 1, irelative: 2, auth_irelative: 3, symbols: &[], lld: true, combine: true };
            let mut input = Vec::new();
            let mut expected = Vec::new();
            for (kinds, output) in [([3u64, 1, 2, 4], &mut input), ([1, 4, 2, 3], &mut expected)] {
                for kind in kinds {
                    for value in [kind * 8, kind] {
                        output.extend(if big { value.to_be_bytes() } else { value.to_le_bytes() });
                    }
                }
            }
            if big {
                records::<16, 8, true>(&mut input, &order);
            } else {
                records::<16, 8, false>(&mut input, &order);
            }
            assert_eq!(input, expected);
        }
    }
}
