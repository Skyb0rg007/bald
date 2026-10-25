#[allow(dead_code)]
mod reference;
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_COMDAT_SELECT_ANY, IMAGE_COMDAT_SELECT_NODUPLICATES};
use bald_pe_comdat::Comdat;
use bald_pe_incr_model::keys::{section_key, section_keys};
use bald_pe_write_types::InputSectionId;

#[test]
fn complete_keys_match_original_for_arbitrary_forward_and_cyclic_associations() {
    let mut seed = 0x123456789abcdef0u64;
    for count in [0, 1, 2, 3, 16, 31, 64, 127] {
        let mut data = vec![0u8; 20 + count * 40];
        data[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        data[2..4].copy_from_slice(&(count as u16).to_le_bytes());
        for i in 0..count {
            let name: &[u8] = [b".text".as_slice(), b".rdata", b".CRT$XLC", b".tls$M"][i % 4];
            data[20 + i * 40..20 + i * 40 + name.len()].copy_from_slice(name);
        }
        let object = CoffObject::parse("keys.obj", &data).unwrap();
        for _ in 0..64 {
            let roles: Vec<_> = (0..count)
                .map(|_| {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    match seed >> 60 {
                        0..=3 => None,
                        4 => Some(Comdat::Discarded),
                        5..=7 => Some(Comdat::Leader {
                            key: b"entry",
                            selection: if seed & 1 == 0 {
                                IMAGE_COMDAT_SELECT_ANY
                            } else {
                                IMAGE_COMDAT_SELECT_NODUPLICATES
                            },
                        }),
                        _ => Some(Comdat::Associative {
                            parent: InputSectionId::from_usize_unchecked(
                                (seed >> 16) as usize % count,
                            ),
                        }),
                    }
                })
                .collect();
            assert_eq!(
                section_keys(&object, &roles),
                reference::section_keys(&object, &roles)
            );
            if count != 0 {
                let index = (seed as usize) % count;
                assert_eq!(
                    section_key(&object, &roles, index, 42),
                    reference::section_key(&object, &roles, index, 42)
                );
            }
        }
    }
}

#[test]
fn decimal_suffixes_keep_original_bytes_and_capacity_at_width_boundaries() {
    let mut data = vec![0u8; 60];
    data[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    data[2..4].copy_from_slice(&1u16.to_le_bytes());
    data[20..25].copy_from_slice(b".text");
    let object = CoffObject::parse("ordinal.obj", &data).unwrap();
    for ordinal in [
        0,
        1,
        9,
        10,
        99,
        100,
        999,
        1000,
        9999,
        10000,
        u32::MAX as usize,
        usize::MAX,
    ] {
        for roles in [[None], [Some(Comdat::Discarded)]] {
            let actual = section_key(&object, &roles, 0, ordinal);
            let expected = reference::section_key(&object, &roles, 0, ordinal);
            assert_eq!(actual, expected);
            assert_eq!(actual.capacity(), expected.capacity());
        }
    }
}
