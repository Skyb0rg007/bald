use bald_elf_types::{
    Arch, R_AARCH64_ABS32, R_AARCH64_ABS64, R_RISCV_64, R_RISCV_ALIGN, R_X86_64_64, R_X86_64_TLSGD,
};
use bald_input_fingerprint::relocation_windows;

fn table(records: &[(u64, u32, u64)]) -> Vec<u8> {
    records
        .iter()
        .flat_map(|&(at, kind, addend)| [at, u64::from(kind), addend])
        .flat_map(u64::to_le_bytes)
        .collect()
}

#[test]
fn every_short_order_matches_the_independent_protected_byte_union() {
    for (arch, wide, special) in [
        (Arch::X86_64, R_X86_64_64, R_X86_64_TLSGD),
        (Arch::Aarch64, R_AARCH64_ABS64, R_AARCH64_ABS32),
        (Arch::Riscv64, R_RISCV_64, R_RISCV_ALIGN),
        (Arch::Ppc64, 38, 1), // ADDR64 and ADDR32
    ] {
        for alloc in [false, true] {
            // Repeated, adjacent, overlapping, nested and reversed ranges;
            // TLS windows can begin before a preceding field's offset.
            let alphabet = [
                (0, wide, 0),
                (8, wide, 0),
                (24, wide, 0),
                (4, wide, 0),
                (8, special, 12),
                (16, special, 12),
                (48, wide, 0),
                (56, special, 12),
            ];
            let singles: Vec<_> = alphabet
                .iter()
                .map(|record| relocation_windows(arch, &table(&[*record]), 64, alloc))
                .collect();
            for count in 0..=4 {
                for mut code in 0..8usize.pow(count) {
                    let mut records = Vec::new();
                    let mut protected = [false; 64];
                    let mut valid = true;
                    for _ in 0..count {
                        let index = code % 8;
                        code /= 8;
                        records.push(alphabet[index]);
                        if let Some(ranges) = &singles[index] {
                            for &(start, end) in ranges {
                                protected[start..end].fill(true);
                            }
                        } else {
                            valid = false;
                        }
                    }
                    let actual = relocation_windows(arch, &table(&records), 64, alloc);
                    if !valid {
                        assert!(actual.is_none(), "{arch:?}, {alloc}, {records:?}");
                        continue;
                    }
                    // Derive canonical runs from a byte mask, independent of
                    // the collector's ordering, sorting and coalescing logic.
                    let mut expected = Vec::new();
                    let mut start = None;
                    for (at, keep) in protected.into_iter().chain([false]).enumerate() {
                        match (start, keep) {
                            (None, true) => start = Some(at),
                            (Some(from), false) => {
                                expected.push((from, at));
                                start = None;
                            }
                            _ => {}
                        }
                    }
                    assert_eq!(actual.unwrap(), expected, "{arch:?}, {alloc}, {records:?}");
                }
            }
        }
    }
}
