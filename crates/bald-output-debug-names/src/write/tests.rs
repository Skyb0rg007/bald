use crate::{Attr, Entry, Index, Name, write};
use bald_binary_read::endian::Endian;

/// The DWARF 5 name hash: DJB over ASCII-lowercased bytes.
fn djb(bytes: &[u8]) -> u32 {
    bytes.iter().fold(5381u32, |hash, byte| hash.wrapping_mul(33).wrapping_add(u32::from(byte.to_ascii_lowercase())))
}

const STRINGS: &[u8] = b"alpha\0\0\0\0\0\0\0\0\0\0\0beta\0\0\0\0\0\0\0\0\0\0\0\0gamma\0";

fn input(count: usize, shapes: usize, units: usize) -> Index<'static> {
    let mut index = Index {
        units: (0..units).map(|i| i as u32 * 16).collect(),
        augmentation: b"LLVM0700".to_vec(),
        ..Index::default()
    };
    index.names = [b"alpha".as_slice(), b"beta", b"gamma"]
        .iter()
        .enumerate()
        .map(|(i, &bytes)| Name { bytes, string: i as u32 * 16, hash: djb(bytes), entries: Vec::new() })
        .collect();
    for id in 0..count {
        let mut attrs = Vec::new();
        for (at, form) in [0x0b, 0x05, 0x06, 0x07, 0x0f, 0x19].into_iter().enumerate() {
            attrs.push(Attr { index: at as u64 + 5, form, value: (id % 128) as u64 });
        }
        if id != 0 {
            attrs.push(Attr { index: 4, form: 0x13, value: 0 });
        }
        attrs.insert(id % (attrs.len() + 1), Attr { index: 1, form: 0x06, value: (id % units) as u64 });
        index.entries.push(Entry { tag: (id % shapes) as u64 + 0x2e, attrs, parent: (id != 0).then_some(id / 2) });
        index.names[id % 3].entries.push(id);
        if id.is_multiple_of(7) {
            // One entry can be referenced by more than one name list.
            index.names[(id + 1) % 3].entries.push(id);
        }
    }
    index
}

#[test]
fn written_indexes_read_back_with_the_same_tables() {
    for endian in [Endian::Little, Endian::Big] {
        for units in [1, 256, 65536] {
            for (count, shapes) in [(0, 1), (1, 1), (1024, 1), (1024, 16), (1024, 1024)] {
                let written = write::index(input(count, shapes, units), endian).unwrap();
                let word = |at| endian.read32(&written, at).unwrap();
                assert_eq!([word(8), word(20), word(24)], [units as u32, 4, 3]);
                assert_eq!(&written[36..44], b"LLVM0700");
                // Merging drops names without entries. Rereading renumbers
                // abbreviations in name order, then reaches a fixed point.
                if count >= 3 {
                    let merged = crate::merge(&written, STRINGS, endian).unwrap();
                    assert_eq!(&merged[4..36], &written[4..36]);
                    let again = crate::merge(&merged, STRINGS, endian).unwrap();
                    assert_eq!(again, merged, "count={count}, shapes={shapes}, units={units}, {endian:?}");
                }
            }
        }
    }
}

#[test]
fn implicit_and_explicit_cu_attributes_merge_identically() {
    for endian in [Endian::Little, Endian::Big] {
        let make = |implicit: bool| {
            let mut abbrev = vec![1, 0x2e, 3, 0x13];
            if !implicit {
                abbrev.extend_from_slice(&[1, 0x0b]);
            }
            abbrev.extend_from_slice(&[0, 0, 0]);
            let mut bytes = vec![0; 4];
            bytes.extend_from_slice(&endian.bytes16(5));
            bytes.extend_from_slice(&[0, 0]);
            for word in [1, 0, 0, 0, 1, abbrev.len() as u32, 0, 0, 0, 0] {
                bytes.extend_from_slice(&endian.bytes32(word));
            }
            bytes.extend_from_slice(&abbrev);
            bytes.push(1);
            bytes.extend_from_slice(&endian.bytes32(42));
            if !implicit {
                bytes.push(0);
            }
            bytes.push(0);
            let length = bytes.len() as u32 - 4;
            bytes[..4].copy_from_slice(&endian.bytes32(length));
            crate::merge(&bytes, b"alpha\0", endian).unwrap()
        };
        assert_eq!(make(true), make(false));
    }
}

#[test]
fn bucket_tables_follow_hash_order_across_power_boundaries_and_collisions() {
    for count in [0usize, 1, 2, 3, 4, 7, 8, 9, 31, 32, 33, 255, 256, 257, 1023] {
        let storage: Vec<Vec<u8>> = (0..count).map(|i| i.to_le_bytes().to_vec()).collect();
        for endian in [Endian::Little, Endian::Big] {
            let make = || Index {
                units: vec![0],
                names: storage
                    .iter()
                    .enumerate()
                    .map(|(i, bytes)| Name {
                        bytes,
                        string: i as u32 * 16,
                        hash: match i % 5 {
                            0 => 0,
                            1 => u32::MAX,
                            2 => (i as u32).wrapping_mul(0x9e37_79b9),
                            3 => 1 << 31,
                            _ => i as u32,
                        },
                        entries: Vec::new(),
                    })
                    .collect(),
                ..Index::default()
            };
            let names = make();
            let mut expected: Vec<_> = names.names.iter().map(|name| (name.hash, name.bytes, name.string)).collect();
            let written = write::index(names, endian).unwrap();
            let word = |at: usize| endian.read32(&written, at).unwrap();
            let buckets = count.next_power_of_two() as u32;
            assert_eq!([word(20), word(24)], [buckets, count as u32]);
            // Rows sort by bucket, then hash and spelling; each bucket names its first row.
            expected.sort_by_key(|&(hash, bytes, _)| (hash & (buckets - 1), hash, bytes));
            let table = 36 + 4;
            let hashes = table + 4 * buckets as usize;
            let strings = hashes + 4 * count;
            for (row, &(hash, _, string)) in expected.iter().enumerate() {
                assert_eq!([word(hashes + 4 * row), word(strings + 4 * row)], [hash, string]);
            }
            for bucket in 0..buckets {
                let first = expected.iter().position(|&(hash, ..)| hash & (buckets - 1) == bucket);
                assert_eq!(word(table + 4 * bucket as usize), first.map_or(0, |row| row as u32 + 1));
            }
        }
    }
}
