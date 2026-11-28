use bald_binary_read::endian::{ByteOrder, Le};
use bald_codeview_reindex::{Replay, replay};
use bald_codeview_types::{FIRST, Index, Map, Records, Space};

fn record(space: usize, index: usize) -> Vec<u8> {
    let mut bytes = vec![0, 0];
    bytes.extend_from_slice(&(if space == 0 { 0x150au16 } else { 0x1605 }).to_le_bytes());
    bytes.extend_from_slice(&(if space == 0 { 0x74u32 } else { 0 }).to_le_bytes());
    bytes.extend_from_slice(format!("identity_{index}\0").as_bytes());
    // CodeView pads each record to four bytes, as type tables store them.
    let pad = (4 - bytes.len() % 4) % 4;
    bytes.extend((1..=pad).rev().map(|i| 0xf0 + i as u8));
    let size = u16::try_from(bytes.len() - 2).unwrap();
    Le::put_at::<u16>(&mut bytes, 0, size);
    bytes
}

/// A type stream holding `record(space, i)` for each `i`, both namespaces.
fn stream(order: &[usize]) -> Vec<u8> {
    let mut raw = 4u32.to_le_bytes().to_vec();
    for space in 0..2 {
        for &i in order {
            raw.extend_from_slice(&record(space, i));
        }
    }
    raw
}

fn records(replay: &Replay, space: usize) -> Vec<Vec<u8>> {
    let records = &replay.records[space];
    (0..records.len()).map(|i| records.get(i).unwrap().to_vec()).collect()
}

fn indices(values: &[u32]) -> Vec<Index> {
    let types = values.iter().map(|&value| Index { space: Space::Type, value });
    types.chain(values.iter().map(|&value| Index { space: Space::Id, value })).collect()
}

#[test]
fn replay_keeps_baseline_identities_through_growth_and_shrinkage() {
    // Four records per namespace; the edited module owns record 2, which is
    // preceded by two older records (kept in place) and followed by record 3.
    let mut old = [Records::default(), Records::default()];
    for (space, records) in old.iter_mut().enumerate() {
        for i in 0..4 {
            records.push(&record(space, i)).unwrap();
        }
    }
    let baseline = stream(&[2]);
    let map = Map::embedded(indices(&[FIRST + 2]));
    let identity: Vec<_> = (0..4).map(|i| FIRST + i).collect();
    let (before, after) = ([2; 2], [3; 2]);

    let same =
        replay(&stream(&[2]), &baseline, &map, &old, &[identity.clone(), identity.clone()], before, after).unwrap();
    assert_eq!(same.mapping, [identity.clone(), identity.clone()]);
    assert_eq!(same.after, [3, 3]);
    assert_eq!(*same.local.records, *indices(&[FIRST + 2]));
    for space in 0..2 {
        assert_eq!(records(&same, space), (0..4).map(|i| record(space, i)).collect::<Vec<_>>());
    }

    // Five new records follow the module's own; record 3 moves after them.
    let grown =
        replay(&stream(&[2, 4, 5, 6, 7, 8]), &baseline, &map, &old, &[identity.clone(), identity], before, after)
            .unwrap();
    let moved = vec![FIRST, FIRST + 1, FIRST + 2, FIRST + 8];
    assert_eq!(grown.mapping, [moved.clone(), moved]);
    assert_eq!(grown.after, [8, 8]);
    assert_eq!(*grown.local.records, *indices(&(2..8).map(|i| FIRST + i).collect::<Vec<_>>()));
    for space in 0..2 {
        let order = [0, 1, 2, 4, 5, 6, 7, 8, 3];
        assert_eq!(records(&grown, space), order.map(|i| record(space, i)));
    }

    // Dropping the new records again brings record 3 back to its place.
    let shrunk =
        replay(&stream(&[2]), &baseline, &map, &grown.records, &grown.mapping.clone(), before, [3; 2]).unwrap();
    let identity: Vec<_> = (0..4).map(|i| FIRST + i).collect();
    assert_eq!(shrunk.mapping, [identity.clone(), identity]);
    assert_eq!(shrunk.after, [3, 3]);
    for space in 0..2 {
        assert_eq!(records(&shrunk, space), (0..4).map(|i| record(space, i)).collect::<Vec<_>>());
    }
}
