//! Full public proof construction and update encoding, with untimed decode checks.
use bald_cache_codec::Cursor;
use bald_pe_incr_ordered_state::{Groups, Owner, Proof, Row};
use std::{hint::black_box, time::Instant};
fn fixture(
    count: usize,
    width: usize,
    shape: &str,
) -> ([Vec<Row>; 2], Vec<Owner>, Groups<'static>) {
    let mask = match shape {
        "tls" => 1,
        "callbacks" => 2,
        _ => 3,
    };
    let owners: Vec<_> = (0..count)
        .map(|id| Owner {
            id: id as u32,
            groups: mask,
            shapes: [[id as u8; 16], [0xa5; 16]],
        })
        .collect();
    let mut groups = Groups::new(Proof::default());
    groups.extents[0] = Some((3, 1u64 << 40, 8192));
    for owner in &owners {
        groups.updates.insert(owner.id, *owner);
        groups
            .changed_rows
            .insert(owner.id, [Vec::new(), Vec::new()]);
    }
    let mut rows: [Vec<Row>; 2] = std::array::from_fn(|_| Vec::new());
    for ordinal in 0..width {
        for owner in (0..count).rev() {
            for (id, rows) in rows.iter_mut().enumerate() {
                if mask & (1 << id) == 0 {
                    continue;
                }
                let name = if id == 0 {
                    b".tls$M".as_slice()
                } else {
                    b".CRT$XLM"
                };
                let mut key = format!("key-{owner:08}-{ordinal:04}\0").into_bytes();
                let definitions = if shape == "wide" {
                    key.extend_from_slice(&[0xfe; 64]);
                    (0..4)
                        .map(|n| (1 + ordinal as u128 * 16 + n, n as u32))
                        .collect()
                } else {
                    Vec::new()
                };
                let row = Row {
                    owner: owner as u32,
                    ordinal: ordinal as u32,
                    output: 3 + id as u32,
                    alignment: 1 << (ordinal % 5),
                    offset: (1u64 << 40) + (owner * 128 + ordinal * 16) as u64,
                    len: if ordinal % 7 == 0 { 0 } else { 8 },
                    key,
                    name: name.to_vec(),
                    definitions,
                };
                groups.changed_rows.get_mut(&(owner as u32)).unwrap()[id].push(row.clone());
                rows.push(row);
            }
        }
    }
    (rows, owners, groups)
}
fn fingerprint(bytes: &[u8]) -> u128 {
    twox_hash::XxHash3_128::oneshot(bytes)
}
fn update(groups: &Groups<'_>) -> Vec<u8> {
    let mut bytes = vec![0x5a; 32];
    groups.encode_updates(&mut bytes);
    bytes
}
pub fn run() {
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = &args[1];
    let parts: Vec<_> = case.split('-').collect();
    let count = parts[0].parse().unwrap();
    let width = parts[1].parse().unwrap();
    let n: usize = args[2].parse().unwrap();
    let (rows, owners, groups) = fixture(count, width, parts[2]);
    let proof = Proof::record([&rows[0], &rows[1]], &owners);
    let borrowed = Proof::borrowed(proof.bytes()).unwrap();
    for (id, group_rows) in rows.iter().enumerate() {
        let mut expected = group_rows.clone();
        expected.sort_by_key(|r| r.owner);
        assert_eq!(borrowed.rows(id).unwrap(), expected);
        for owner in &owners {
            assert_eq!(borrowed.owner(owner.id).unwrap(), Some(*owner));
            assert_eq!(
                borrowed.owner_rows(owner.id, id).unwrap(),
                groups.changed_rows[&owner.id][id]
            );
        }
    }
    let updates = update(&groups);
    let mut cursor = Cursor::new(&updates[32..]);
    let restored = Groups::decode_updates(Proof::default(), &mut cursor, count).unwrap();
    assert!(cursor.is_done());
    assert_eq!(restored.updates, groups.updates);
    assert_eq!(restored.changed_rows, groups.changed_rows);
    assert_eq!(restored.extents, groups.extents);
    let expected = if parts[3] == "record" {
        proof.bytes()
    } else {
        &updates
    };
    let length = expected.len();
    let fingerprint = fingerprint(expected);
    let begin = Instant::now();
    if parts[3] == "record" {
        for _ in 0..n {
            black_box(Proof::record(
                black_box([&rows[0], &rows[1]]),
                black_box(&owners),
            ));
        }
    } else {
        for _ in 0..n {
            black_box(update(black_box(&groups)));
        }
    }
    let ns = begin.elapsed().as_nanos();
    if parts[3] == "record" {
        assert_eq!(
            Proof::record([&rows[0], &rows[1]], &owners).bytes(),
            expected
        );
    } else {
        assert_eq!(update(&groups), expected);
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{n},\"ns\":{ns},\"fingerprint\":{fingerprint},\"length\":{length}}}"
    );
}
