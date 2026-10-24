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
fn complete_encoded_tables_match_reference_for_shared_and_unsorted_offsets() {
    for count in [0, 1, 2, 17, 257, 4096, 65536] {
        let types: Vec<_> = (0..count)
            .map(|i| [0, 1, 0x8000, u16::MAX][i % 4])
            .collect();
        for modules in [1, 3, 65] {
            for shape in 0..4 {
                let mut references = vec![Vec::new(); modules];
                let mut state = 0x123456789abcdef0u64;
                for i in 0..count {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    let offset = match shape {
                        0 => (count - i - 1) as u32 * 8,
                        1 => (state as u32) % (count as u32 / 16).max(1),
                        2 => u32::MAX,
                        _ => [0, 0x8000_0000, u32::MAX][i % 3],
                    };
                    references[i % modules].push(offset);
                }
                let guid = std::array::from_fn(|i| i as u8 * 17);
                let actual = encode(guid, &types, &references);
                assert_eq!(
                    actual,
                    reference::encode(guid, &types, &references),
                    "count={count}, modules={modules}, shape={shape}"
                );
                let uses = Uses::decode(&actual[0], &actual[1], &guid).unwrap();
                for (i, &expected) in types.iter().enumerate() {
                    assert_eq!(uses.type_count(FIRST + i as u32), expected);
                }
            }
        }
    }
    assert_eq!(
        encode([0; 16], &[], &[]),
        reference::encode([0; 16], &[], &[])
    );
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

#[test]
fn mixed_type_id_and_sentinel_maps_preserve_repeated_moves() {
    for len in [0, 1, 17, 257] {
        for layout in 0..5 {
            let records: Vec<_> = (0..len * 2)
                .map(|i| match layout {
                    1 => Index {
                        space: Space::Id,
                        value: u32::MAX,
                    },
                    2 => Index {
                        space: Space::Type,
                        value: u32::MAX,
                    },
                    3 if i % 3 == 0 => Index {
                        space: Space::Id,
                        value: 0,
                    },
                    3 if i % 3 == 1 => Index {
                        space: Space::Type,
                        value: u32::MAX,
                    },
                    _ => Index {
                        space: Space::Type,
                        value: FIRST + (i % if layout == 4 { len.min(3) } else { len }) as u32,
                    },
                })
                .collect();
            let mut counts = vec![1u16; len];
            for index in &records {
                if index.space == Space::Type && index.value != u32::MAX {
                    counts[(index.value - FIRST) as usize] += 1;
                }
            }
            for count in counts.iter_mut().step_by(9) {
                *count = u16::MAX;
            }
            let mut new_records: Vec<_> = records.iter().rev().copied().collect();
            for i in len..len + 3 {
                new_records.extend(
                    [Index {
                        space: Space::Type,
                        value: FIRST + i as u32,
                    }; 2],
                );
            }
            let old = Map::embedded(records);
            let new = Map::embedded(new_records);
            let empty = Map::embedded(vec![]);
            let [types, globals] = encode([7; 16], &counts, &[]);
            let mut actual = Uses::decode(&types, &globals, &[7; 16]).unwrap();
            let mut expected = reference::Uses::decode(&types, &globals, &[7; 16]).unwrap();
            for (old, new) in [(&old, &new), (&new, &empty), (&empty, &new)] {
                assert_eq!(
                    actual.move_types(old, new, len + 3).unwrap(),
                    expected.move_types(old, new, len + 3).unwrap()
                );
                assert_eq!(
                    actual.writes([9; 16]),
                    expected.writes([9; 16]),
                    "len={len} layout={layout}"
                );
            }
        }
    }
}

#[test]
fn invalid_moves_keep_errors_and_partial_updates() {
    for (counts, old, new, len) in [
        (vec![0, 1], vec![0], vec![], 2),
        (vec![1, 0], vec![0, 1], vec![], 2),
        (vec![1, 1], vec![], vec![0, 2], 2),
        (vec![1, 1], vec![], vec![], 1),
        (vec![1, 1], vec![2], vec![], 2),
    ] {
        let [types, globals] = encode([7; 16], &counts, &[]);
        let mut actual = Uses::decode(&types, &globals, &[7; 16]).unwrap();
        let mut expected = reference::Uses::decode(&types, &globals, &[7; 16]).unwrap();
        let (old, new) = (map(old), map(new));
        let a = actual.move_types(&old, &new, len).unwrap_err().to_string();
        let b = expected
            .move_types(&old, &new, len)
            .unwrap_err()
            .to_string();
        assert_eq!(a, b);
        assert_eq!(actual.writes([9; 16]), expected.writes([9; 16]));
    }
}
