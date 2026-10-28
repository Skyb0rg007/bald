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
    // A constant decoder width and byte order keep architecture decisions out
    // of the repeatedly evaluated key and let LLVM use direct integer loads.
    match (arch.reloc_entry_size(), arch.big_endian()) {
        (8, false) => records::<8, 4, false>(bytes, &order),
        (8, true) => records::<8, 4, true>(bytes, &order),
        (12, false) => records::<12, 4, false>(bytes, &order),
        (12, true) => records::<12, 4, true>(bytes, &order),
        (16, false) => records::<16, 8, false>(bytes, &order),
        (16, true) => records::<16, 8, true>(bytes, &order),
        (24, false) => records::<24, 8, false>(bytes, &order),
        (24, true) => records::<24, 8, true>(bytes, &order),
        _ => unreachable!("ELF relocation record size"),
    }
}

fn records<const N: usize, const WIDTH: usize, const BIG: bool>(
    bytes: &mut [u8],
    order: &Order<'_>,
) {
    let key = |record: &[u8; N]| {
        let word = |at: usize| {
            if WIDTH == 4 {
                let bytes = record[at..at + 4].try_into().unwrap();
                u64::from(if BIG {
                    u32::from_be_bytes(bytes)
                } else {
                    u32::from_le_bytes(bytes)
                })
            } else {
                let bytes = record[at..at + 8].try_into().unwrap();
                if BIG {
                    u64::from_be_bytes(bytes)
                } else {
                    u64::from_le_bytes(bytes)
                }
            }
        };
        let offset = word(0);
        let info = word(WIDTH);
        let (symbol, kind) = if WIDTH == 4 {
            (info >> 8, info as u32 & 255)
        } else {
            (info >> 32, info as u32)
        };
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
        if order.lld && order.combine {
            (category, symbol, offset)
        } else {
            (category, 0, 0)
        }
    };
    let (records, remainder) = bytes.as_chunks_mut::<N>();
    debug_assert!(remainder.is_empty());
    if !records.is_sorted_by_key(&key) {
        if !order.lld || !order.combine {
            records.sort_by_key(&key);
        } else {
            records.sort_unstable_by_key(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{records, Order};

    #[test]
    fn elf64_rel_decoder_retains_both_byte_orders() {
        for big in [false, true] {
            let order = Order {
                relative: 1,
                irelative: 2,
                auth_irelative: 3,
                symbols: &[],
                lld: true,
                combine: true,
            };
            let mut input = Vec::new();
            let mut expected = Vec::new();
            for (kinds, output) in [([3u64, 1, 2, 4], &mut input), ([1, 4, 2, 3], &mut expected)] {
                for kind in kinds {
                    for value in [kind * 8, kind] {
                        output.extend(if big {
                            value.to_be_bytes()
                        } else {
                            value.to_le_bytes()
                        });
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
