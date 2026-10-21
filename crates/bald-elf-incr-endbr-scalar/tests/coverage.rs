use bald_elf_incr_endbr_scalar::coverage::survivors;
use bald_elf_types::{R_X86_64_64, R_X86_64_NONE, R_X86_64_PC32};
fn table(fields: &[(u64, u32)]) -> Vec<u8> {
    fields
        .iter()
        .flat_map(|&(offset, kind)| {
            [
                offset.to_le_bytes(),
                u64::from(kind).to_le_bytes(),
                0u64.to_le_bytes(),
            ]
            .concat()
        })
        .collect()
}
#[test]
fn latest_writer_masks_match_an_independent_byte_oracle_for_unordered_overlaps() {
    let mut seed = 701u64;
    for count in [0usize, 1, 17, 129] {
        for _ in 0..16 {
            let fields: Vec<_> = (0..count)
                .map(|_| {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    (
                        seed % 64,
                        if seed & 4 == 0 {
                            R_X86_64_PC32
                        } else {
                            R_X86_64_64
                        },
                    )
                })
                .collect();
            let actual = survivors(&table(&fields)).unwrap();
            let mut expected = vec![0u8; count];
            let mut latest = vec![None; 72];
            for (ordinal, &(offset, kind)) in fields.iter().enumerate() {
                for byte in offset..offset + if kind == R_X86_64_64 { 8 } else { 4 } {
                    latest[byte as usize] = Some(ordinal);
                }
            }
            for (byte, owner) in latest.into_iter().enumerate() {
                if let Some(ordinal) = owner {
                    expected[ordinal] |= 1 << (byte as u64 - fields[ordinal].0);
                }
            }
            assert_eq!(actual, expected);
        }
    }
}
#[test]
fn adjacent_fields_noops_overflows_and_bad_records_are_distinguished() {
    assert_eq!(
        survivors(&table(&[
            (0, R_X86_64_64),
            (8, R_X86_64_PC32),
            (u64::MAX, R_X86_64_NONE)
        ])),
        Some(vec![255, 15, 0])
    );
    assert_eq!(
        survivors(&table(&[(0, R_X86_64_64), (0, R_X86_64_64)])),
        Some(vec![0, 255])
    );
    assert!(survivors(&table(&[(u64::MAX - 4, R_X86_64_64)])).is_none());
    assert!(survivors(&table(&[(0, u32::MAX)])).is_none());
    assert!(survivors(&[0; 23]).is_none());
}
