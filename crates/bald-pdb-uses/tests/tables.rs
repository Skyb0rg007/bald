use bald_codeview_types::{FIRST, Index, Map, Space};
use bald_pdb_uses::uses::{FileWrites, Uses, encode};
use std::collections::{BTreeMap, BTreeSet};

fn map(indices: impl IntoIterator<Item = usize>) -> Map {
    Map::embedded(indices.into_iter().map(|i| Index { space: Space::Type, value: FIRST + i as u32 }).collect())
}

/// A table file: `BUSEREFS`, the GUID, the entry count, then the entries.
fn file(guid: [u8; 16], entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"BUSEREFS".to_vec();
    out.extend_from_slice(&guid);
    out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    out.extend(entries.iter().flatten());
    out
}
fn type_file(guid: [u8; 16], counts: &[u16]) -> Vec<u8> {
    file(guid, &counts.iter().map(|count| count.to_le_bytes().to_vec()).collect::<Vec<_>>())
}
fn global_file(guid: [u8; 16], counts: &BTreeMap<u32, u32>) -> Vec<u8> {
    let entries: Vec<_> =
        counts.iter().map(|(offset, count)| [offset.to_le_bytes(), count.to_le_bytes()].concat()).collect();
    file(guid, &entries)
}

/// A table file with `writes` applied, as a patch commits them.
fn apply(mut file: Vec<u8>, (writes, len): &FileWrites) -> Vec<u8> {
    file.resize(*len as usize, 0);
    for (at, bytes) in writes {
        file[*at as usize..*at as usize + bytes.len()].copy_from_slice(bytes);
    }
    file
}

/// Type counts as a patch should leave them: an old use is released unless
/// its count saturated, a new one added (saturating); returns the old uses
/// no longer counted.
fn model_types(counts: &mut Vec<u16>, old: &Map, new: &Map, len: usize) -> BTreeSet<u32> {
    counts.resize(len, 0);
    let slots = |map: &Map| -> Vec<u32> {
        (map.records.iter())
            .filter(|index| index.space == Space::Type && index.value != u32::MAX)
            .map(|index| index.value)
            .collect()
    };
    let old = slots(old);
    for &index in &old {
        let count = &mut counts[(index - FIRST) as usize];
        if *count != u16::MAX {
            *count -= 1;
        }
    }
    for index in slots(new) {
        let count = &mut counts[(index - FIRST) as usize];
        *count = count.saturating_add(1);
    }
    old.into_iter().filter(|&index| counts[(index - FIRST) as usize] == 0).collect()
}

#[test]
fn encoded_tables_count_types_and_shared_unsorted_global_offsets() {
    for count in [0, 1, 2, 17, 257, 4096, 65536] {
        let types: Vec<_> = (0..count).map(|i| [0, 1, 0x8000, u16::MAX][i % 4]).collect();
        for modules in [1, 3, 65] {
            for shape in 0..4 {
                let mut references = vec![Vec::new(); modules];
                let mut globals = BTreeMap::new();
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
                    *globals.entry(offset).or_insert(0) += 1;
                }
                let guid = std::array::from_fn(|i| i as u8 * 17);
                let actual = encode(guid, &types, &references);
                let context = format!("count={count}, modules={modules}, shape={shape}");
                assert_eq!(actual[0], type_file(guid, &types), "{context}");
                assert_eq!(actual[1], global_file(guid, &globals), "{context}");
                let uses = Uses::decode(&actual[0], &actual[1], &guid).unwrap();
                for (i, &expected) in types.iter().enumerate() {
                    assert_eq!(uses.type_count(FIRST + i as u32), expected);
                }
            }
        }
    }
    assert_eq!(encode([0; 16], &[], &[]), [type_file([0; 16], &[]), global_file([0; 16], &BTreeMap::new())]);
}

#[test]
fn moved_counts_write_back_to_complete_tables() {
    for len in [0, 1, 2, 16, 64, 65, 66, 127, 128, 129, 4096] {
        let counts: Vec<_> = (0..len).map(|i| if i % 11 == 0 { u16::MAX } else { 1 + (i % 3) as u16 }).collect();
        let globals: Vec<_> = (0..len).map(|i| 8 + i as u32 * 16).collect();
        let repeated: Vec<_> = globals.iter().step_by(3).copied().collect();
        let [types, global_bytes] = encode([7; 16], &counts, &[globals.clone(), repeated.clone()]);
        let mut global_counts = BTreeMap::new();
        for &offset in globals.iter().chain(&repeated) {
            *global_counts.entry(offset).or_insert(0u32) += 1;
        }
        for step in [0, 1, 2, 32, 63, 64, 65, 128, 1000] {
            let selected: Vec<_> = if step == 0 { vec![] } else { (0..len).step_by(step).collect() };
            for appended in [0, 1, 17] {
                let mut uses = Uses::decode(&types, &global_bytes, &[7; 16]).unwrap();
                let mut expected = counts.clone();
                let old = map(selected.iter().copied());
                let new = map(selected.iter().copied().filter(|i| i % 3 != 0).chain(len..len + appended));
                let retired = uses.move_types(&old, &new, len + appended).unwrap();
                let model = model_types(&mut expected, &old, &new, len + appended);
                assert_eq!(retired.into_iter().collect::<BTreeSet<_>>(), model);

                let old: Vec<_> = selected.iter().map(|&i| globals[i]).collect();
                let new: Vec<_> = selected
                    .iter()
                    .copied()
                    .filter(|i| i % 3 != 0)
                    .map(|i| globals[i])
                    .chain((len..len + appended).map(|i| 8 + i as u32 * 16))
                    .collect();
                let mut expected_globals = global_counts.clone();
                for offset in &old {
                    *expected_globals.get_mut(offset).unwrap() -= 1;
                }
                for &offset in &new {
                    *expected_globals.entry(offset).or_insert(0) += 1;
                }
                let gone: Vec<_> = old.iter().copied().filter(|offset| expected_globals[offset] == 0).collect();
                assert_eq!(uses.move_globals(&old, &new).unwrap(), gone);

                let [type_writes, global_writes] = uses.writes([9; 16]);
                let context = format!("len={len}, step={step}, appended={appended}");
                assert_eq!(apply(types.clone(), &type_writes), type_file([9; 16], &expected), "{context}");
                let globals_now = apply(global_bytes.clone(), &global_writes);
                assert_eq!(globals_now, global_file([9; 16], &expected_globals), "{context}");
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
    let mut uses = Uses::decode(&types, &globals, &[7; 16]).unwrap();
    let indices = map([1, 2]);
    assert!(uses.move_types(&indices, &indices, 3).unwrap().is_empty());
    let offsets = [0, 0x8000_0000, u32::MAX];
    assert!(uses.move_globals(&offsets, &offsets).unwrap().is_empty());
    let [type_writes, global_writes] = uses.writes([8; 16]);
    let retagged = |mut file: Vec<u8>| {
        file[8..24].fill(8);
        file
    };
    assert_eq!(apply(types.clone(), &type_writes), retagged(types));
    assert_eq!(apply(globals.clone(), &global_writes), retagged(globals));
}

#[test]
fn mixed_type_id_and_sentinel_maps_count_through_repeated_moves() {
    for len in [0, 1, 17, 257] {
        for layout in 0..5 {
            let records: Vec<_> = (0..len * 2)
                .map(|i| match layout {
                    1 => Index { space: Space::Id, value: u32::MAX },
                    2 => Index { space: Space::Type, value: u32::MAX },
                    3 if i % 3 == 0 => Index { space: Space::Id, value: 0 },
                    3 if i % 3 == 1 => Index { space: Space::Type, value: u32::MAX },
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
                new_records.extend([Index { space: Space::Type, value: FIRST + i as u32 }; 2]);
            }
            let old = Map::embedded(records);
            let new = Map::embedded(new_records);
            let empty = Map::embedded(vec![]);
            let [types, globals] = encode([7; 16], &counts, &[]);
            let mut uses = Uses::decode(&types, &globals, &[7; 16]).unwrap();
            let mut expected = counts.clone();
            for (old, new) in [(&old, &new), (&new, &empty), (&empty, &new)] {
                let retired = uses.move_types(old, new, len + 3).unwrap();
                let model = model_types(&mut expected, old, new, len + 3);
                assert_eq!(retired.into_iter().collect::<BTreeSet<_>>(), model);
                let [type_writes, _] = uses.writes([9; 16]);
                let context = format!("len={len} layout={layout}");
                assert_eq!(apply(types.clone(), &type_writes), type_file([9; 16], &expected), "{context}");
            }
        }
    }
}

/// A failed move reports why and keeps the changes made before it.
#[test]
fn invalid_moves_report_errors_and_keep_partial_updates() {
    for (counts, old, new, len, message, after) in [
        (vec![0, 1], vec![0], vec![], 2, "a type use count underflows", vec![0, 1]),
        (vec![1, 0], vec![0, 1], vec![], 2, "a type use count underflows", vec![0, 0]),
        (vec![1, 1], vec![], vec![0, 2], 2, "a type use is out of range", vec![2, 1]),
        (vec![1, 1], vec![], vec![], 1, "the TPI stream shrank", vec![1, 1]),
        (vec![1, 1], vec![2], vec![], 2, "a type use is out of range", vec![1, 1]),
    ] {
        let [types, globals] = encode([7; 16], &counts, &[]);
        let mut uses = Uses::decode(&types, &globals, &[7; 16]).unwrap();
        let error = uses.move_types(&map(old), &map(new), len).unwrap_err().to_string();
        assert_eq!(error, message);
        let [type_writes, _] = uses.writes([9; 16]);
        assert_eq!(apply(types, &type_writes), type_file([9; 16], &after), "{message}");
    }
}
