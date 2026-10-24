mod reference;

use bald_codeview_reindex::replay;
use bald_codeview_types::{FIRST, Index, Map, Records, Space};

fn record(space: usize, index: usize) -> Vec<u8> {
    let mut bytes = vec![0, 0];
    bytes.extend_from_slice(&(if space == 0 { 0x150au16 } else { 0x1605 }).to_le_bytes());
    bytes.extend_from_slice(&(if space == 0 { 0x74u32 } else { 0 }).to_le_bytes());
    bytes.extend_from_slice(format!("identity_{index}\0").as_bytes());
    let size = u16::try_from(bytes.len() - 2).unwrap();
    bytes[..2].copy_from_slice(&size.to_le_bytes());
    bytes
}

#[test]
fn replay_matches_original_through_permutations_growth_and_shrinkage() {
    for count in [0, 1, 31, 32, 33, 257] {
        for (start, end) in [(0, 0), (count / 2, count * 3 / 4), (count, count)] {
            let mut old = [Records::default(), Records::default()];
            let mut baseline = 4u32.to_le_bytes().to_vec();
            let mut indices = Vec::new();
            for (space, records) in old.iter_mut().enumerate() {
                for i in 0..count {
                    let bytes = record(space, i);
                    records.push(&bytes).unwrap();
                    if (start..end).contains(&i) {
                        baseline.extend_from_slice(&bytes);
                        indices.push(Index {
                            space: if space == 0 { Space::Type } else { Space::Id },
                            value: FIRST + i as u32,
                        });
                    }
                }
            }
            let map = Map::embedded(indices);
            let mut previous = [
                (0..count).map(|i| FIRST + i as u32).collect(),
                (0..count).map(|i| FIRST + i as u32).collect(),
            ];
            for (edit, added) in [0, 5, 35, 1, 0].into_iter().enumerate() {
                let mut raw = 4u32.to_le_bytes().to_vec();
                for space in 0..2 {
                    let mut order: Vec<_> = (start..end).chain(count..count + added).collect();
                    if edit % 2 == 1 {
                        order.reverse();
                    }
                    for i in order {
                        raw.extend_from_slice(&record(space, i));
                    }
                }
                let actual =
                    replay(&raw, &baseline, &map, &old, &previous, [start; 2], [end; 2]).unwrap();
                let expected =
                    reference::replay(&raw, &baseline, &map, &old, &previous, [start; 2], [end; 2])
                        .unwrap();
                assert_eq!(actual.mapping, expected.mapping);
                assert_eq!(actual.after, expected.after);
                assert_eq!(actual.local.records, expected.local.records);
                assert_eq!(actual.local.id_start, expected.local.id_start);
                for space in 0..2 {
                    assert_eq!(actual.records[space].bytes, expected.records[space].bytes);
                    assert_eq!(
                        actual.records[space].offsets,
                        expected.records[space].offsets
                    );
                }
                previous = actual.mapping;
                old = actual.records;
            }
        }
    }
}
