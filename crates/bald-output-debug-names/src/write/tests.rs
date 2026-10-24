mod reference;

use crate::{Attr, Entry, Index, Name, write};
use bald_binary_read::endian::Endian;

fn input(count: usize, shapes: usize, units: usize) -> Index<'static> {
    let mut index = Index {
        units: (0..units).map(|i| i as u32 * 16).collect(),
        augmentation: b"LLVM0700".to_vec(),
        ..Index::default()
    };
    index.names = [b"alpha".as_slice(), b"beta", b"gamma"]
        .iter()
        .enumerate()
        .map(|(i, &bytes)| Name {
            bytes,
            string: i as u32 * 16,
            hash: i as u32 * 12345,
            entries: Vec::new(),
        })
        .collect();
    for id in 0..count {
        let mut attrs = Vec::new();
        for (at, form) in [0x0b, 0x05, 0x06, 0x07, 0x0f, 0x19].into_iter().enumerate() {
            attrs.push(Attr {
                index: at as u64 + 5,
                form,
                value: (id % 128) as u64,
            });
        }
        if id != 0 {
            attrs.push(Attr {
                index: 4,
                form: 0x13,
                value: 0,
            });
        }
        attrs.insert(
            id % (attrs.len() + 1),
            Attr {
                index: 1,
                form: 0x06,
                value: (id % units) as u64,
            },
        );
        index.entries.push(Entry {
            tag: (id % shapes) as u64 + 0x2e,
            attrs,
            parent: (id != 0).then_some(id / 2),
        });
        index.names[id % 3].entries.push(id);
        if id.is_multiple_of(7) {
            // One entry can be referenced by more than one name list.
            index.names[(id + 1) % 3].entries.push(id);
        }
    }
    index
}

#[test]
fn scratch_keys_preserve_all_output_bytes_and_abbreviation_codes() {
    for endian in [Endian::Little, Endian::Big] {
        for units in [1, 256, 65536] {
            for (count, shapes) in [(0, 1), (1, 1), (1024, 1), (1024, 16), (1024, 1024)] {
                let actual = write::index(input(count, shapes, units), endian).unwrap();
                let expected = reference::index(input(count, shapes, units), endian).unwrap();
                assert_eq!(
                    actual, expected,
                    "count={count}, shapes={shapes}, units={units}, {endian:?}"
                );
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
fn bucket_masks_keep_order_across_power_boundaries_and_hash_collisions() {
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
            assert_eq!(
                write::index(make(), endian).unwrap(),
                reference::index(make(), endian).unwrap(),
                "{count} {endian:?}"
            );
        }
    }
}
