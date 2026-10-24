//! Complete public codecs and authenticated index construction; fixtures untimed.
use bald_pe_incr_provider_facts::{
    Fact,
    codec::{
        Aligner, Alignment, Binding, Definer, Owner, Selection, decode_selection, encode_selection,
    },
    encode, lookup,
};
use std::{collections::BTreeMap, hint::black_box, time::Instant};

fn fingerprint(bytes: impl IntoIterator<Item = u8>) -> u64 {
    bytes
        .into_iter()
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)))
}

pub fn run() {
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = &args[1];
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[1].parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let shape = parts[2];
    let invalid = count != 0 && shape == "invalid";
    let primary = if shape == "align" { 0 } else { count };
    let secondary = if shape == "align" {
        count
    } else if matches!(shape, "mixed" | "invalid") {
        count / 2
    } else {
        0
    };
    let (ns, hash, length);
    if parts[0] == "owner" {
        let owner = Owner {
            guard: u64::MAX - 7,
            fixed: 0x1234_5678_9abc_def0,
            bindings: (0..primary)
                .map(|i| Binding {
                    key: i as u128 * 17,
                    value: i as u32 ^ 0xfedc_ba98,
                    ty: (i as u16).wrapping_mul(31),
                    kind: if invalid {
                        0
                    } else if i % 2 == 0 {
                        1
                    } else {
                        3
                    },
                })
                .collect(),
            alignments: (0..secondary)
                .map(|i| Alignment {
                    key: i as u128 * 19,
                    value: if invalid { 3 } else { 1u64 << (i % 31) },
                })
                .collect(),
        };
        let bytes = owner.encode();
        assert_eq!(bytes.len(), 40 + primary * 23 + secondary * 24);
        let decoded = Owner::decode(&bytes);
        if invalid {
            assert!(decoded.is_none());
        } else {
            assert_eq!(decoded.as_ref(), Some(&owner));
        }
        hash = fingerprint(bytes.iter().copied());
        length = bytes.len();
        let start = Instant::now();
        for _ in 0..iterations {
            if parts[3] == "encode" {
                black_box(black_box(&owner).encode());
            } else {
                black_box(Owner::decode(black_box(&bytes)));
            }
        }
        ns = start.elapsed().as_nanos();
    } else if parts[0] == "selection" {
        let row = Selection {
            alignment: 1024,
            rows: (0..primary)
                .map(|i| Definer {
                    owner: i as u32 * 3,
                    guard: i as u64 ^ u64::MAX,
                    kind: if invalid { 0 } else { 1 + (i % 3) as u8 },
                    value: i as u32 ^ 0xabcd_ef01,
                })
                .collect(),
            aligners: (0..secondary)
                .map(|i| Aligner {
                    owner: i as u32 * 7,
                    guard: i as u64 ^ 0xa5a5,
                    value: if invalid { 3 } else { 1u64 << (i % 31) },
                })
                .collect(),
        };
        let bytes = encode_selection(row.alignment, &row.rows, &row.aligners);
        assert_eq!(bytes.len(), 32 + primary * 17 + secondary * 20);
        let decoded = decode_selection(&bytes);
        if invalid {
            assert!(decoded.is_none());
        } else {
            assert_eq!(decoded.as_ref(), Some(&row));
        }
        hash = fingerprint(bytes.iter().copied());
        length = bytes.len();
        let start = Instant::now();
        for _ in 0..iterations {
            if parts[3] == "encode" {
                let input = black_box(&row);
                black_box(encode_selection(
                    input.alignment,
                    &input.rows,
                    &input.aligners,
                ));
            } else {
                black_box(decode_selection(black_box(&bytes)));
            }
        }
        ns = start.elapsed().as_nanos();
    } else {
        assert_eq!(parts[0], "index");
        let facts: Vec<_> = (0..count)
            .map(|i| {
                let key = if shape == "reverse" {
                    count - i - 1
                } else if shape == "shuffled" {
                    i.wrapping_mul(7919) % count
                } else {
                    i
                };
                Fact {
                    name: key as u128 * 17,
                    kind: 3,
                    value: 64 + key as u64 % 32,
                }
            })
            .collect();
        let records = encode([7; 16], 9, 11, facts.clone()).unwrap();
        let map: BTreeMap<_, _> = records.iter().map(|(key, bytes)| (*key, bytes)).collect();
        for i in [0, count / 2, count.saturating_sub(1), count] {
            let actual = lookup([7; 16], 9, 11, i as u128 * 17, 3, |key| {
                map.get(&key).copied()
            });
            assert_eq!(actual, (i < count).then_some(64 + i as u64 % 32));
        }
        hash = fingerprint(
            records
                .iter()
                .flat_map(|(key, bytes)| key.iter().chain(bytes.iter()))
                .copied(),
        );
        length = records.iter().map(|(_, bytes)| bytes.len()).sum();
        let start = Instant::now();
        for _ in 0..iterations {
            let (generation, owner, guard) = black_box(([7; 16], 9, 11));
            if parts[3] == "lookup" {
                let records = black_box(&map);
                for i in black_box([0, count / 2, count.saturating_sub(1), count]) {
                    black_box(lookup(generation, owner, guard, i as u128 * 17, 3, |key| {
                        records.get(&key).copied()
                    }));
                }
            } else {
                black_box(encode(generation, owner, guard, black_box(&facts).clone()));
            }
        }
        ns = start.elapsed().as_nanos();
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{ns},\"fingerprint\":{hash},\"length\":{length}}}"
    );
}
