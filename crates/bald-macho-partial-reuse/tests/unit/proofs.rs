use super::{correction, external, external_key, field, field_key};
use bald_macho_types::RelocationInfo;

fn record() -> RelocationInfo {
    RelocationInfo {
        r_address: 16,
        r_info: 0x5c00_0003,
    }
}
#[test]
fn external_proofs_use_mapped_indices_and_current_offsets() {
    let a = RelocationInfo {
        r_address: 5,
        r_info: 0x1c00_0001,
    };
    let b = RelocationInfo {
        r_address: 37,
        r_info: 0x1c00_0099,
    };
    assert_eq!(external_key(a, 9, 48), external_key(b, 9, 48));
    assert_eq!(
        bytemuck::bytes_of(&external(a, 9, 48, None)),
        bytemuck::bytes_of(&external(b, 9, 48, None))
    );
    assert_ne!(external_key(a, 9, 48), external_key(a, 10, 48));
    assert_ne!(external_key(a, 9, 48), external_key(a, 9, 49));
    assert_ne!(external_key(a, 9, 48), external_key(record(), 9, 48));
}
#[test]
fn local_proofs_ignore_unconsumed_delta_and_normalize_co_movement() {
    let bytes = [3; 4];
    let key =
        |t, s, subtract, pcrel| field_key(&bytes, correction(t, s, subtract, pcrel), record());
    assert_eq!(key(8, 1, false, false), key(8, 999, false, false));
    assert_eq!(key(100, 88, false, true), key(200, 188, false, true));
    assert_eq!(
        key(100, 88, true, true),
        key(200, u64::MAX - 11, true, true)
    );
    assert_eq!(key(8, 0, false, false), key((1 << 32) + 8, 0, false, false));
    assert_ne!(key(8, 0, false, false), key(9, 0, false, false));
}
#[test]
fn equal_field_proofs_preserve_all_widths_wrapping_and_subtraction_pairs() {
    let values = [0, 1, 17, u32::MAX as u64, 1 << 32, 1 << 63, u64::MAX];
    let mut seen = std::collections::HashMap::new();
    for width in [1, 2, 4, 8] {
        for input in values {
            for target in values {
                for source in values {
                    for subtract in [false, true] {
                        for pcrel in [false, true] {
                            let mut bytes = input.to_le_bytes()[..width].to_vec();
                            let key = field_key(
                                &bytes,
                                correction(target, source, subtract, pcrel),
                                record(),
                            );
                            let r =
                                field(&mut bytes, target, source, subtract, pcrel, record(), None);
                            let value = if subtract {
                                input.wrapping_sub(target)
                            } else {
                                input.wrapping_add(target)
                            };
                            let value = if pcrel {
                                value.wrapping_sub(source)
                            } else {
                                value
                            };
                            assert_eq!(bytes, value.to_le_bytes()[..width]);
                            bytes.extend_from_slice(bytemuck::bytes_of(&r));
                            if let Some(old) = seen.insert(key, bytes.clone()) {
                                assert_eq!(old, bytes);
                            }
                        }
                    }
                }
            }
        }
    }
}
#[test]
fn sequential_overlaps_observe_the_bytes_written_by_the_previous_field() {
    let mut bytes = [0; 8];
    let before = field_key(&bytes[2..6], 17, record());
    field(&mut bytes[..4], 0x10000, 0, false, false, record(), None);
    assert_ne!(before, field_key(&bytes[2..6], 17, record()));
    let old = field_key(&bytes[2..6], 17, record());
    let mut changed = record();
    changed.r_address += 1;
    assert_ne!(old, field_key(&bytes[2..6], 17, changed));
    field(&mut bytes[2..6], 17, 0, false, false, record(), None);
    assert_eq!(&bytes[2..6], &18u32.to_le_bytes());
}
