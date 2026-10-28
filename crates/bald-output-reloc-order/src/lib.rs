//! Runtime relocation order: resolvers may read slots filled by earlier records.
use bald_elf_abi::Sym;
use bald_elf_types::{Arch, SHN_UNDEF, STT_GNU_IFUNC};

pub fn sort(bytes: &mut [u8], arch: Arch, symbols: &[Sym], lld: bool, combine: bool) {
    let relative = bald_elf_arch_dynamic::r_relative(arch);
    let irelative = bald_elf_arch_dynamic::r_irelative(arch);
    let auth_irelative = matches!(arch, Arch::Aarch64 | Arch::Aarch64Be).then_some(1044);
    // All dynamic records are staged little-endian; their owner swaps the
    // complete table only after this ordering pass.
    let big = false;
    let key = |record: &[u8]| {
        let word = |at: usize, width: usize| {
            let mut value = 0u64;
            for i in 0..width {
                value |= u64::from(record[at + i]) << (8 * if big { width - 1 - i } else { i });
            }
            value
        };
        let width = arch.word_size() as usize;
        let offset = word(0, width);
        let info = word(width, width);
        let (symbol, kind) = if width == 4 {
            (info >> 8, info as u32 & 255)
        } else {
            (info >> 32, info as u32)
        };
        let category = if kind == irelative || auth_irelative == Some(kind) {
            3
        } else if !lld
            && symbols
                .get(symbol as usize)
                .is_some_and(|sym| sym.sym_type() == STT_GNU_IFUNC && sym.st_shndx != SHN_UNDEF)
        {
            2
        } else if kind == relative {
            0
        } else {
            1
        };
        if lld && combine {
            (category, symbol, offset)
        } else {
            (category, 0, 0)
        }
    };
    fn records<const N: usize>(
        bytes: &mut [u8],
        key: impl Fn(&[u8]) -> (u8, u64, u64),
        stable: bool,
    ) {
        let (records, remainder) = bytes.as_chunks_mut::<N>();
        debug_assert!(remainder.is_empty());
        if !records.is_sorted_by_key(|record| key(record)) {
            if stable {
                records.sort_by_key(|record| key(record));
            } else {
                records.sort_unstable_by_key(|record| key(record));
            }
        }
    }
    match arch.reloc_entry_size() {
        8 => records::<8>(bytes, key, !lld || !combine),
        12 => records::<12>(bytes, key, !lld || !combine),
        16 => records::<16>(bytes, key, !lld || !combine),
        24 => records::<24>(bytes, key, !lld || !combine),
        _ => unreachable!("ELF relocation record size"),
    }
}
