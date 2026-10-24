#[allow(dead_code)]
mod reference;

use bald_codeview_types::{FIRST, Index, Map, Space};
use bald_pdb_uses::uses::{Uses, encode};

fn map(indices: impl IntoIterator<Item = usize>) -> Map {
    Map::embedded(
        indices
            .into_iter()
            .map(|i| Index {
                space: Space::Type,
                value: FIRST + i as u32,
            })
            .collect(),
    )
}

#[test]
fn fixed_entries_preserve_complete_write_plans_and_buffer_capacities() {
    for len in [0, 1, 2, 16, 64, 65, 66, 127, 128, 129, 4096] {
        let counts: Vec<_> = (0..len)
            .map(|i| {
                if i % 11 == 0 {
                    u16::MAX
                } else {
                    1 + (i % 3) as u16
                }
            })
            .collect();
        let globals: Vec<_> = (0..len).map(|i| 8 + i as u32 * 16).collect();
        let repeated: Vec<_> = globals.iter().step_by(3).copied().collect();
        let [type_file, global_file] = encode([7; 16], &counts, &[globals.clone(), repeated]);
        for step in [0, 1, 2, 32, 63, 64, 65, 128, 1000] {
            let selected: Vec<_> = if step == 0 {
                vec![]
            } else {
                (0..len).step_by(step).collect()
            };
            for appended in [0, 1, 17] {
                let mut actual = Uses::decode(&type_file, &global_file, &[7; 16]).unwrap();
                let mut expected =
                    reference::Uses::decode(&type_file, &global_file, &[7; 16]).unwrap();
                let old = map(selected.iter().copied());
                let new = map(selected
                    .iter()
                    .copied()
                    .filter(|i| i % 3 != 0)
                    .chain(len..len + appended));
                assert_eq!(
                    actual.move_types(&old, &new, len + appended).unwrap(),
                    expected.move_types(&old, &new, len + appended).unwrap()
                );
                let old: Vec<_> = selected.iter().map(|&i| globals[i]).collect();
                let new: Vec<_> = selected
                    .iter()
                    .copied()
                    .filter(|i| i % 3 != 0)
                    .map(|i| globals[i])
                    .chain((len..len + appended).map(|i| 8 + i as u32 * 16))
                    .collect();
                assert_eq!(
                    actual.move_globals(&old, &new).unwrap(),
                    expected.move_globals(&old, &new).unwrap()
                );
                for guid in [[9; 16], [0xab; 16]] {
                    let a = actual.writes(guid);
                    let b = expected.writes(guid);
                    assert_eq!(a, b, "len={len}, step={step}, appended={appended}");
                    for ((a, _), (b, _)) in a.iter().zip(&b) {
                        assert!(a.capacity() <= b.capacity());
                        for ((_, a), (_, b)) in a.iter().zip(b) {
                            assert!(a.capacity() <= b.capacity());
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn high_offset_and_count_bits_keep_their_little_endian_layout() {
    let counts = [0, 0x8000, u16::MAX];
    let globals = vec![0, 0x8000_0000, u32::MAX];
    let [types, mut globals] = encode([7; 16], &counts, &[globals]);
    for (i, count) in [1u32, 0x8000_0000, u32::MAX].iter().enumerate() {
        globals[36 + i * 8..40 + i * 8].copy_from_slice(&count.to_le_bytes());
    }
    let mut a = Uses::decode(&types, &globals, &[7; 16]).unwrap();
    let mut b = reference::Uses::decode(&types, &globals, &[7; 16]).unwrap();
    let types = map([1, 2]);
    a.move_types(&types, &types, 3).unwrap();
    b.move_types(&types, &types, 3).unwrap();
    let offsets = [0, 0x8000_0000, u32::MAX];
    a.move_globals(&offsets, &offsets).unwrap();
    b.move_globals(&offsets, &offsets).unwrap();
    assert_eq!(a.writes([8; 16]), b.writes([8; 16]));
}
