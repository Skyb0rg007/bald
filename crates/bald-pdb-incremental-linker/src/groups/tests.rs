use std::borrow::Cow;

use super::{S_COFFGROUP, S_SECTION, group_of, kind, merge};
use bald_codeview_types::u16_at;
use bald_pdb_model::{CoffGroup, put32};

fn slow(records: &mut Vec<Vec<u8>>, group: &CoffGroup) {
    let key = (group.name.as_slice(), group.characteristics);
    let mut insert = None;
    for (i, record) in records.iter_mut().enumerate() {
        match kind(record) {
            S_SECTION if u16_at(record, 4).unwrap() == group.section => insert = Some(i + 1),
            S_COFFGROUP => {
                let (section, name, chars, offset, size) = group_of(record).unwrap();
                if section != group.section {
                    continue;
                }
                if (name, chars) == key {
                    let start = offset.min(group.offset);
                    let end = (offset + size).max(group.offset + group.size);
                    put32(record, 12, start);
                    put32(record, 4, end - start);
                    return;
                }
                if (name, chars) < key {
                    insert = Some(i + 1);
                }
            }
            _ => {}
        }
    }
    if let Some(at) = insert {
        let mut record = Vec::new();
        bald_pdb_linker::group_record(&mut record, group).unwrap();
        records.insert(at, record);
    }
}
fn section(number: u16) -> Vec<u8> {
    let mut record = vec![0; 20];
    record[..2].copy_from_slice(&18u16.to_le_bytes());
    record[2..4].copy_from_slice(&S_SECTION.to_le_bytes());
    record[4..6].copy_from_slice(&number.to_le_bytes());
    record
}
#[test]
fn indexed_merge_matches_sequential_insertion_with_duplicates_and_unordered_records() {
    let mut random = 51u64;
    let mut next = || {
        random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
        (random >> 32) as u32
    };
    for case in 0..256 {
        let mut records = vec![section(1), section(2)];
        let mut groups = Vec::new();
        for _ in 0..64 {
            let group = CoffGroup {
                name: format!(".text${}", next() % 24).into_bytes(),
                section: 1 + (next() % 3) as u16,
                characteristics: next() % 2,
                offset: next() % 512,
                size: next() % 24,
            };
            if next() % 3 == 0 {
                let mut record = Vec::new();
                bald_pdb_linker::group_record(&mut record, &group).unwrap();
                let at = next() as usize % (records.len() + 1);
                records.insert(at, record);
            } else {
                groups.push(group);
            }
        }
        let mut expected = records.clone();
        for group in &groups {
            slow(&mut expected, group);
        }
        let mut borrowed = records
            .iter()
            .map(|r| Cow::Borrowed(r.as_slice()))
            .collect();
        merge(&mut borrowed, &groups).unwrap();
        records = borrowed.into_iter().map(Cow::into_owned).collect();
        assert_eq!(records, expected, "case {case}");
    }
}

#[test]
fn indexed_and_small_merges_preserve_first_matches_and_insertion_anchors() {
    for old_count in [0, 1, 32, 512] {
        for incoming in [0, 1, 16, 17, 64] {
            let mut records = vec![section(2), section(1)];
            for i in 0..old_count {
                // Repeated keys at different positions, with distinct extents.
                let key = i * 73 % 37;
                let group = CoffGroup {
                    section: (1 + key % 3) as u16,
                    name: format!("g{key:03}").into_bytes(),
                    characteristics: (key % 2) as u32,
                    offset: (i * 100) as u32,
                    size: 17,
                };
                let mut record = Vec::new();
                bald_pdb_linker::group_record(&mut record, &group).unwrap();
                records.push(record);
                if i == old_count / 2 {
                    records.push(section(1));
                }
            }
            let groups: Vec<_> = (0..incoming)
                .map(|i| {
                    let key = i * 53 % 113;
                    CoffGroup {
                        section: (1 + key % 3) as u16,
                        name: format!("g{key:03}").into_bytes(),
                        characteristics: (key % 2) as u32,
                        offset: (i * 13) as u32,
                        size: (i * 7) as u32,
                    }
                })
                .collect();
            let mut expected = records.clone();
            for group in &groups {
                slow(&mut expected, group);
            }
            let mut borrowed = records
                .iter()
                .map(|r| Cow::Borrowed(r.as_slice()))
                .collect();
            merge(&mut borrowed, &groups).unwrap();
            records = borrowed.into_iter().map(Cow::into_owned).collect();
            assert_eq!(records, expected, "old={old_count} incoming={incoming}");
        }
    }
}

#[test]
fn pending_spans_keep_key_fields_and_union_repeated_updates() {
    let long = b"section".repeat(36);
    for prefix in [b"".as_slice(), b"\xff\x80", "目录".as_bytes(), &long] {
        for old_count in [0, 64] {
            for incoming in [17, 64, 176] {
                for reversed in [false, true] {
                    let make = |i: usize, key: usize, period: usize| CoffGroup {
                        name: if prefix.is_empty() {
                            Vec::new()
                        } else {
                            [prefix, format!("{key:02}").as_bytes()].concat()
                        },
                        section: (1 + key % 3) as u16,
                        characteristics: u32::MAX - (key * 2 + i / period % 2) as u32,
                        offset: (i * 53 % 257) as u32,
                        size: (i % 19) as u32,
                    };
                    let mut records = vec![section(2), section(1)];
                    for i in 0..old_count {
                        let mut record = Vec::new();
                        bald_pdb_linker::group_record(&mut record, &make(i, i % 7, 7)).unwrap();
                        records.push(record);
                    }
                    if reversed {
                        records.reverse();
                    }
                    let groups: Vec<_> = (0..incoming).map(|i| make(i, i * 5 % 11, 11)).collect();
                    let mut expected = records.clone();
                    for group in &groups {
                        slow(&mut expected, group);
                    }
                    let mut borrowed = records
                        .iter()
                        .map(|r| Cow::Borrowed(r.as_slice()))
                        .collect();
                    merge(&mut borrowed, &groups).unwrap();
                    records = borrowed.into_iter().map(Cow::into_owned).collect();
                    assert_eq!(
                        records, expected,
                        "prefix={prefix:?} old={old_count} incoming={incoming} reversed={reversed}"
                    );
                }
            }
        }
    }
}

#[test]
fn contained_updates_borrow_records_and_growth_owns_only_the_changed_record() {
    let group = CoffGroup {
        name: b".text".to_vec(),
        section: 1,
        characteristics: 7,
        offset: 16,
        size: 64,
    };
    let mut encoded = Vec::new();
    bald_pdb_linker::group_record(&mut encoded, &group).unwrap();
    let section = section(1);
    let opaque = [2, 0, 0xff, 0x7f];
    for incoming in [1, 16, 17, 64] {
        let mut records = vec![
            Cow::Borrowed(section.as_slice()),
            Cow::Borrowed(encoded.as_slice()),
            Cow::Borrowed(opaque.as_slice()),
        ];
        merge(&mut records, &vec![group.clone(); incoming]).unwrap();
        assert!(
            records
                .iter()
                .all(|record| matches!(record, Cow::Borrowed(_)))
        );
        let mut grown = group.clone();
        grown.offset = 8;
        grown.size = 96;
        merge(&mut records, &vec![grown; incoming]).unwrap();
        assert!(matches!(records[0], Cow::Borrowed(_)));
        assert!(matches!(records[1], Cow::Owned(_)));
        assert!(matches!(records[2], Cow::Borrowed(_)));
        let (_, _, _, offset, size) = group_of(&records[1]).unwrap();
        assert_eq!((offset, size), (8, 96));
        assert_eq!(records[2].as_ref(), opaque);
    }
}
